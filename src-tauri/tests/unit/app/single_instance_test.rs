use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows::Win32::System::Threading::WaitForSingleObject;

use crate::app::single_instance::{
    build_show_event_sd_for_test, create_show_event_for_test, signal_existing_instance_for_test,
};

#[test]
fn creates_show_event_with_medium_il_sddl_and_signals_it() {
    assert!(
        build_show_event_sd_for_test().is_some(),
        "SDDL security descriptor for single-instance show event must build cleanly"
    );
    let name = format!("Local\\LarkSingleInstanceTestEvent_{}", std::process::id());
    let raw = create_show_event_for_test(&name).expect("create show event");
    let h = HANDLE(raw as *mut core::ffi::c_void);
    signal_existing_instance_for_test(&name);
    // SAFETY: `h` is a valid live event handle returned by `create_show_event_for_test`.
    let wait = unsafe { WaitForSingleObject(h, 500) };
    // SAFETY: Closing the test event handle created above once.
    unsafe {
        let _ = CloseHandle(h);
    }
    assert_eq!(wait, WAIT_OBJECT_0);
}
