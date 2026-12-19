pub const FORMATS: [&str; 7] = [
    critx_protocol::Plan::FORMAT,
    critx_protocol::Run::FORMAT,
    critx_protocol::Decision::FORMAT,
    critx_protocol::Profile::FORMAT,
    critx_protocol::CriticVerdict::FORMAT,
    critx_protocol::ReleaseAuthorization::FORMAT,
    critx_protocol::ReleaseAuthorizationV2::FORMAT,
];

#[macro_export]
macro_rules! fuzz_target {
    ($run:path) => {
        #[unsafe(no_mangle)]
        unsafe extern "C" fn LLVMFuzzerTestOneInput(data: *const u8, size: usize) -> i32 {
            // SAFETY: libFuzzer supplies a readable buffer for the duration of this call.
            $run(unsafe { std::slice::from_raw_parts(data, size) });
            0
        }
    };
}
