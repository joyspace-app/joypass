use std::ffi::{CStr, c_char, c_int};
use std::os::unix::process::parent_id;
use std::panic::catch_unwind;
use std::process;
use std::ptr;

use joypass_local::{Connection, Request};

use crate::agent::ask;
use crate::client::Client;

const PAM_SUCCESS: c_int = 0;
const PAM_AUTH_ERR: c_int = 7;
const PAM_IGNORE: c_int = 25;

#[repr(C)]
pub struct PamHandle {
    private: [u8; 0],
}

#[link(name = "pam")]
unsafe extern "C" {
    fn pam_get_user(
        handle: *mut PamHandle,
        user: *mut *const c_char,
        prompt: *const c_char,
    ) -> c_int;
    fn pam_getenv(handle: *mut PamHandle, name: *const c_char) -> *const c_char;
}

unsafe extern "C" {
    fn _exit(status: c_int) -> !;
}

unsafe fn user_name(handle: *mut PamHandle) -> Option<String> {
    let mut user = ptr::null();
    let status = unsafe { pam_get_user(handle, &mut user, ptr::null()) };
    if status != PAM_SUCCESS || user.is_null() {
        return None;
    }
    let user = unsafe { CStr::from_ptr(user) };
    user.to_str().ok().map(str::to_owned)
}

unsafe fn needs_passkey(handle: *mut PamHandle) -> bool {
    let methods = unsafe { pam_getenv(handle, c"SSH_AUTH_INFO_0".as_ptr()) };
    if methods.is_null() {
        return true;
    }
    let methods = unsafe { CStr::from_ptr(methods) }.to_bytes();
    let mut methods = methods.split(|c| *c == b'\n').filter(|m| !m.is_empty());
    let mut found = false;
    let independent = methods.all(|method| {
        found = true;
        let name = method.split(|c| *c == b' ').next();
        matches!(
            name,
            Some(b"publickey" | b"hostbased" | b"gssapi-with-mic" | b"gssapi-keyex")
        )
    });
    !(found && independent)
}

fn authenticate(user: Option<String>) -> bool {
    let Some(client) = Client::find() else {
        return false;
    };
    let allowed = || {
        let request = Request::Authenticate {
            connection: Connection::of_process(parent_id())?,
            user: user?,
            source: client.address,
        };
        ask(&client, &request)
    };
    let allowed = allowed().is_some();
    if !allowed {
        client.disconnect();
    }
    allowed
}

fn open_session(user: Option<String>) -> Option<()> {
    let client = Client::find()?;
    let request = Request::OpenSession {
        connection: Connection::of_process(process::id())?,
        user: user?,
    };
    ask(&client, &request)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_authenticate(
    handle: *mut PamHandle,
    _flags: c_int,
    _count: c_int,
    _arguments: *const *const c_char,
) -> c_int {
    let user = unsafe { user_name(handle) };
    match catch_unwind(|| authenticate(user)) {
        Ok(true) => PAM_SUCCESS,
        _ => PAM_AUTH_ERR,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn pam_sm_setcred(
    _handle: *mut PamHandle,
    _flags: c_int,
    _count: c_int,
    _arguments: *const *const c_char,
) -> c_int {
    PAM_IGNORE
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_open_session(
    handle: *mut PamHandle,
    _flags: c_int,
    _count: c_int,
    _arguments: *const *const c_char,
) -> c_int {
    if !unsafe { needs_passkey(handle) } {
        return PAM_IGNORE;
    }
    let user = unsafe { user_name(handle) };
    match catch_unwind(|| open_session(user)) {
        Ok(Some(())) => PAM_SUCCESS,
        _ => unsafe { _exit(255) },
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn pam_sm_close_session(
    _handle: *mut PamHandle,
    _flags: c_int,
    _count: c_int,
    _arguments: *const *const c_char,
) -> c_int {
    PAM_IGNORE
}
