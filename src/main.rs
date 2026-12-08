use io_uring::{opcode, types, IoUring};
use std::collections::VecDeque;
use std::env;
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const QUEUE_DEPTH: u32 = 128;
const SLAB_SLOTS: usize = 128;
const BLOCK_SIZE: usize = 64 * 1024;
const MAX_OVERLAP: usize = 256;

const OP_TAG_CLOSE: u64 = 1u64 << 63;

#[inline(always)]
fn encode_read_ud(slot: usize) -> u64 {
    slot as u64
}

#[inline(always)]
fn encode_close_ud(file_idx: usize) -> u64 {
    OP_TAG_CLOSE | (file_idx as u64)
}

#[inline(always)]
fn decode_ud(ud: u64) -> (bool, usize) {
    let is_close = (ud & OP_TAG_CLOSE) != 0;
    let idx = (ud & ((1u64 << 32) - 1)) as usize;
    (is_close, idx)
}

#[allow(dead_code)]
struct InFlightSlot {
    file_idx: usize,
    offset: u64,
}

struct BufferPool {
    slots: Vec<Box<[u8; BLOCK_SIZE]>>,
}

impl BufferPool {
    fn new() -> Self {
        let slots = (0..SLAB_SLOTS)
            .map(|_| vec![0u8; BLOCK_SIZE].into_boxed_slice().try_into().unwrap())
            .collect();
        Self { slots }
    }

    #[inline(always)]
    fn slot_ptr(&mut self, slot: usize) -> *mut u8 {
        self.slots[slot].as_mut_ptr()
    }

    #[inline(always)]
    fn slot_slice(&self, slot: usize, len: usize) -> &[u8] {
        &self.slots[slot][..len]
    }
}

struct OpenFile {
    // Kept alive until async IORING_OP_CLOSE CQE completes so the fd stays valid
    // during in-flight reads and is closed asynchronously by the kernel.
    _file: Option<OwnedFd>,
    raw_fd: i32,
    next_offset: u64,
    eof: bool,
    close_queued: bool,
    active_ops: usize,
    tail: [u8; MAX_OVERLAP],
    tail_len: usize,
}

fn open_fast(path: &Path) -> Option<OwnedFd> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOATIME,
        )
    };
    if fd < 0 {
        fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    }
    if fd < 0 {
        None
    } else {
        unsafe { libc::posix_fadvise(fd, 0, 0, libc::POSIX_FADV_SEQUENTIAL) };
        Some(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

#[inline(always)]
fn count_matches(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || haystack.len() < needle.len() {
        return 0;
    }
    let first = needle[0];
    let mut count = 0;
    let mut i = 0;
    let end = haystack.len() - needle.len() + 1;
    while i < end {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            count += 1;
            i += needle.len();
        } else {
            i += 1;
        }
    }
    count
}

#[inline(always)]
fn count_boundary_matches(f: &mut OpenFile, curr_chunk: &[u8], needle: &[u8]) -> usize {
    let overlap = needle.len().saturating_sub(1);
    if overlap == 0 || overlap > MAX_OVERLAP {
        return 0;
    }

    let mut hits = 0;
    if f.tail_len > 0 && !curr_chunk.is_empty() {
        let take_curr = overlap.min(curr_chunk.len());
        let mut bridge = [0u8; MAX_OVERLAP * 2];
        let total_bridge = f.tail_len + take_curr;
        bridge[..f.tail_len].copy_from_slice(&f.tail[..f.tail_len]);
        bridge[f.tail_len..total_bridge].copy_from_slice(&curr_chunk[..take_curr]);
        hits = count_matches(&bridge[..total_bridge], needle);
    }

    let save_len = overlap.min(curr_chunk.len());
    if save_len > 0 {
        f.tail[..save_len].copy_from_slice(&curr_chunk[curr_chunk.len() - save_len..]);
        f.tail_len = save_len;
    }

    hits
}

fn print_nerv_banner(target: &Path, needle: &str, ring_depth: u32, pool_mb: usize) {
    println!(
        "\x1b[38;5;208m╔════════════════════════════════════════════════════════════════╗\x1b[0m"
    );
    println!(
        "\x1b[38;5;208m║  NERV // MAGI-01 MELCHIOR — io_uring ASYNC READ + CLOSE       ║\x1b[0m"
    );
    println!(
        "\x1b[38;5;208m║  [MELCHIOR: ACTIVE]  [BALTHASAR: STANDBY]  [CASPER: LINKED]   ║\x1b[0m"
    );
    println!(
        "\x1b[38;5;208m╠════════════════════════════════════════════════════════════════╣\x1b[0m"
    );
    println!(
        "  \x1b[38;5;214mTARGET PATH  \x1b[0m : {}",
        target.display()
    );
    println!("  \x1b[38;5;214mPATTERN KEY  \x1b[0m : \"{}\"", needle);
    println!(
        "  \x1b[38;5;214mRING / POOL  \x1b[0m : SQE={} | POOL={} MB | BLOCK={} KB",
        ring_depth,
        pool_mb,
        BLOCK_SIZE / 1024
    );
    println!(
        "\x1b[38;5;208m╚════════════════════════════════════════════════════════════════╝\x1b[0m"
    );
}

fn main() -> std::io::Result<()> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!(
            "\x1b[38;5;196m[ALERT: PATTERN BLUE // MISSING TARGET ARGUMENTS]\x1b[0m Usage: {} <file_or_dir> <pattern>",
            args[0]
        );
        std::process::exit(1);
    }

    if args[2].len().saturating_sub(1) > MAX_OVERLAP {
        eprintln!(
            "\x1b[38;5;196m[ALERT: OVERLAP EXCEEDS {} BYTES]\x1b[0m",
            MAX_OVERLAP
        );
        std::process::exit(1);
    }

    let target = PathBuf::from(&args[1]);
    let needle_str = &args[2];
    let needle = needle_str.as_bytes();

    print_nerv_banner(
        &target,
        needle_str,
        QUEUE_DEPTH,
        (SLAB_SLOTS * BLOCK_SIZE) / (1024 * 1024),
    );

    let start = Instant::now();
    let mut last_tick = Instant::now();

    let mut ring: IoUring = IoUring::builder().build(QUEUE_DEPTH)?;
    let mut pool = BufferPool::new();

    let mut dir_queue = VecDeque::new();
    let mut files: Vec<Option<OpenFile>> = Vec::with_capacity(64);
    let mut free_file_indices: Vec<usize> = Vec::with_capacity(64);
    let mut active_file_cursor: Vec<usize> = Vec::with_capacity(64);

    let mut files_scanned: usize = 0;

    let meta = fs::metadata(&target)?;
    if meta.is_file() {
        if let Some(owned) = open_fast(&target) {
            let raw_fd = owned.as_raw_fd();
            files.push(Some(OpenFile {
                _file: Some(owned),
                raw_fd,
                next_offset: 0,
                eof: false,
                close_queued: false,
                active_ops: 0,
                tail: [0u8; MAX_OVERLAP],
                tail_len: 0,
            }));
            active_file_cursor.push(0);
            files_scanned = 1;
        }
    } else if meta.is_dir() {
        dir_queue.push_back(target);
    }

    let mut free_slots: Vec<u16> = (0..SLAB_SLOTS as u16).rev().collect();
    let mut slot_meta: Vec<InFlightSlot> = (0..SLAB_SLOTS)
        .map(|_| InFlightSlot {
            file_idx: 0,
            offset: 0,
        })
        .collect();

    let mut total_bytes: u64 = 0;
    let mut total_matches: usize = 0;
    let mut async_closes: usize = 0;
    let mut in_flight_reads: usize = 0;
    let mut in_flight_closes: usize = 0;

    loop {
        if last_tick.elapsed() >= Duration::from_secs(2) {
            eprintln!(
                "\x1b[38;5;220m[MAGI TELEMETRY // +{:0.1}s]\x1b[0m reads={} closes={} MB={:.1} hits={}",
                start.elapsed().as_secs_f64(),
                in_flight_reads,
                in_flight_closes,
                total_bytes as f64 / (1024.0 * 1024.0),
                total_matches
            );
            last_tick = Instant::now();
        }

        while active_file_cursor.len() < 64 {
            let Some(dir) = dir_queue.pop_front() else {
                break;
            };
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                let path = entry.path();
                if ft.is_dir() {
                    dir_queue.push_back(path);
                } else if ft.is_file() {
                    if let Some(owned) = open_fast(&path) {
                        let raw_fd = owned.as_raw_fd();
                        let open_f = OpenFile {
                            _file: Some(owned),
                            raw_fd,
                            next_offset: 0,
                            eof: false,
                            close_queued: false,
                            active_ops: 0,
                            tail: [0u8; MAX_OVERLAP],
                            tail_len: 0,
                        };
                        let idx = if let Some(reused) = free_file_indices.pop() {
                            files[reused] = Some(open_f);
                            reused
                        } else {
                            let i = files.len();
                            files.push(Some(open_f));
                            i
                        };
                        active_file_cursor.push(idx);
                        files_scanned += 1;
                    }
                }
            }
        }

        let mut cursor_pos = 0;
        let mut pushed_reads_this_pass = 0;

        while cursor_pos < active_file_cursor.len() {
            let file_idx = active_file_cursor[cursor_pos];

            // First check if this file is ready for an async Close SQE
            let queue_close = match files[file_idx] {
                Some(ref f) => f.eof && !f.close_queued && f.active_ops == 0,
                None => false,
            };

            if queue_close {
                let raw_fd = files[file_idx].as_ref().unwrap().raw_fd;
                let close_sqe = opcode::Close::new(types::Fd(raw_fd))
                    .build()
                    .user_data(encode_close_ud(file_idx));

                // SAFETY: `raw_fd` has `active_ops == 0` (no pending reads) and remains open until Close CQE.
                unsafe {
                    if ring.submission().push(&close_sqe).is_ok() {
                        if let Some(ref mut f) = files[file_idx] {
                            f.close_queued = true;
                        }
                        in_flight_closes += 1;
                        async_closes += 1;
                        active_file_cursor.swap_remove(cursor_pos);
                        continue;
                    }
                }
                // Submission queue full right now; flush SQ below
                break;
            }

            let is_done_or_closing = match files[file_idx] {
                Some(ref f) => f.eof || f.close_queued,
                None => true,
            };

            if is_done_or_closing {
                cursor_pos += 1;
                continue;
            }

            if free_slots.is_empty() {
                break;
            }

            let slot = free_slots.pop().unwrap() as usize;
            let (raw_fd, offset) = {
                let f = files[file_idx].as_mut().unwrap();
                let off = f.next_offset;
                f.next_offset += BLOCK_SIZE as u64;
                f.active_ops += 1;
                (f.raw_fd, off)
            };

            slot_meta[slot] = InFlightSlot { file_idx, offset };

            let read_sqe =
                opcode::Read::new(types::Fd(raw_fd), pool.slot_ptr(slot), BLOCK_SIZE as u32)
                    .offset(offset)
                    .build()
                    .user_data(encode_read_ud(slot));

            // SAFETY: Buffer slot is owned exclusively by this in-flight Read SQE until CQE returns.
            unsafe {
                if ring.submission().push(&read_sqe).is_err() {
                    free_slots.push(slot as u16);
                    if let Some(ref mut f) = files[file_idx] {
                        f.next_offset -= BLOCK_SIZE as u64;
                        f.active_ops -= 1;
                    }
                    break;
                }
            }

            in_flight_reads += 1;
            pushed_reads_this_pass += 1;

            cursor_pos += 1;
            if cursor_pos >= active_file_cursor.len()
                && !free_slots.is_empty()
                && pushed_reads_this_pass > 0
            {
                cursor_pos = 0;
                pushed_reads_this_pass = 0;
            }
        }

        let total_in_flight = in_flight_reads + in_flight_closes;
        if total_in_flight == 0 && dir_queue.is_empty() && active_file_cursor.is_empty() {
            break;
        }

        if total_in_flight > 0 || ring.submission().len() > 0 {
            ring.submit_and_wait(1)?;
        }

        for cqe in ring.completion() {
            let (is_close, idx) = decode_ud(cqe.user_data());
            let res = cqe.result();

            if is_close {
                in_flight_closes -= 1;
                if let Some(mut f) = files[idx].take() {
                    // Kernel already closed `f.raw_fd`; forget `OwnedFd` so Drop does not
                    // double-close the raw file descriptor.
                    if let Some(owned) = f._file.take() {
                        std::mem::forget(owned);
                    }
                }
                free_file_indices.push(idx);
            } else {
                let slot = idx;
                in_flight_reads -= 1;

                let meta = &slot_meta[slot];
                if let Some(ref mut f) = files[meta.file_idx] {
                    f.active_ops = f.active_ops.saturating_sub(1);
                    if res <= 0 {
                        f.eof = true;
                    } else {
                        let bytes_read = res as usize;
                        if bytes_read < BLOCK_SIZE {
                            f.eof = true;
                        }
                        total_bytes += bytes_read as u64;
                        let buf = pool.slot_slice(slot, bytes_read);
                        total_matches += count_boundary_matches(f, buf, needle);
                        total_matches += count_matches(buf, needle);
                    }
                }

                free_slots.push(slot as u16);
            }
        }
    }

    let elapsed = start.elapsed();
    let mb = total_bytes as f64 / (1024.0 * 1024.0);
    let gb_s = (total_bytes as f64 / 1e9) / elapsed.as_secs_f64();

    println!("\x1b[38;5;46m[MAGI CONSENSUS: APPROVED // ASYNC CLOSE COMPLETE]\x1b[0m");
    println!(
        "  FILES: {} | ASYNC_CLOSES: {} | PAYLOAD: {:.2} MB | ELAPSED: {:.2?} | THROUGHPUT: {:.2} GB/s | HITS: {}",
        files_scanned, async_closes, mb, elapsed, gb_s, total_matches
    );

    Ok(())
}
