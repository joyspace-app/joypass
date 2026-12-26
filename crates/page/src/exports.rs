use std::ptr;

use crate::calls::answer;

const PREFIX: usize = 4;

#[unsafe(no_mangle)]
extern "C" fn reserve(length: usize) -> *mut u8 {
    Box::into_raw(vec![0_u8; length].into_boxed_slice()).cast()
}

#[unsafe(no_mangle)]
unsafe extern "C" fn call(input: *mut u8, length: usize) -> *mut u8 {
    let input = ptr::slice_from_raw_parts_mut(input, length);
    let input = unsafe { Box::from_raw(input) };
    let text = answer(&input);
    let mut output = Vec::with_capacity(PREFIX + text.len());
    output.extend_from_slice(&u32::try_from(text.len()).unwrap_or(0).to_le_bytes());
    output.extend_from_slice(text.as_bytes());
    Box::into_raw(output.into_boxed_slice()).cast::<u8>()
}

#[unsafe(no_mangle)]
unsafe extern "C" fn release(output: *mut u8, length: usize) {
    let output = ptr::slice_from_raw_parts_mut(output, PREFIX + length);
    drop(unsafe { Box::from_raw(output) });
}
