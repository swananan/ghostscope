#[no_mangle]
#[inline(never)]
pub fn split_str(text: &str) {
    std::hint::black_box(text);
}

fn main() {
    loop {
        split_str(std::hint::black_box("left\0right"));
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}
