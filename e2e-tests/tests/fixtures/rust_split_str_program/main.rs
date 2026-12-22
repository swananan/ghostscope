#[no_mangle]
#[inline(never)]
pub fn split_str(text: &str, values: &[i32]) {
    std::hint::black_box((text, values));
}

fn main() {
    loop {
        split_str(
            std::hint::black_box("left\0right"),
            std::hint::black_box(&[11, -22, 33]),
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}
