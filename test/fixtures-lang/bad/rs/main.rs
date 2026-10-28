use std::process::Command;
fn main() {
    Command::new("sh").arg("-c").arg(std::env::args().nth(1).unwrap()).spawn().unwrap();
    let f = unsafe { std::mem::transmute::<*const u8, fn()>(buf.as_ptr()) };
}
