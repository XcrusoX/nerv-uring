# nerv-uring

Asynchronous Linux I/O scanner/engine in Rust built around \`io-uring\` and \`libc\`.

## Usage

~~~fish
cargo run --release -- <path>
~~~

## Build

~~~fish
git clone https://github.com/XcrusoX/nerv-uring.git
cd nerv-uring
cargo build --release
~~~

## Architecture

- Uses an \`io-uring\` ring (queue depth 128) paired with a 128-slot x 64 KiB buffer pool and 256-byte tail overlap buffer.
- Tags \`user_data\` to distinguish read slots from async \`IORING_OP_CLOSE\` completions while keeping \`OwnedFd\` alive until close finishes.
- Release profile enables \`opt-level = 3\`, fat LTO, single codegen unit, and \`target-cpu = native\`.
