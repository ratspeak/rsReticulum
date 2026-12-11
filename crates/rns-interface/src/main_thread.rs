//! The process's main thread. On macOS, this crate creates its CoreBluetooth
//! managers without a queue, so their callbacks arrive on the main dispatch
//! queue, which only runs while the main thread services its run loop. A
//! command-line process that uses Bluetooth runs its work beside that loop.

use std::io;

/// The host thread's stack, Linux's main-thread size on every platform: a
/// debug host's start overflows Windows' 1 MiB main thread.
const HOST_STACK: usize = 8 * 1024 * 1024;

fn host_thread<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> io::Result<std::thread::JoinHandle<T>> {
    std::thread::Builder::new()
        .name("host".into())
        .stack_size(HOST_STACK)
        .spawn(work)
}

/// Runs `work` to completion on its own thread. Call it from `main`: on macOS
/// the main thread services the main run loop meanwhile.
#[cfg(target_os = "macos")]
pub fn run_beside_main_loop<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> io::Result<T> {
    let worker = host_thread(move || {
        let _stop = macos::StopMainLoop;
        work()
    })?;
    // SAFETY: no preconditions; returns once `StopMainLoop` runs on the main queue.
    unsafe { macos::CFRunLoopRun() };
    Ok(worker
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic)))
}

/// Runs `work` on the main dispatch queue, which on macOS runs while the main
/// thread services its run loop (`run_beside_main_loop`); elsewhere at once.
pub fn on_main_queue(work: impl FnOnce() + Send + 'static) {
    #[cfg(target_os = "macos")]
    macos::dispatch(Box::new(work));
    #[cfg(not(target_os = "macos"))]
    work();
}

#[cfg(not(target_os = "macos"))]
pub fn run_beside_main_loop<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> io::Result<T> {
    Ok(host_thread(work)?
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic)))
}

#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::c_void;
    use std::ptr;

    #[repr(C)]
    struct DispatchQueue {
        _opaque: [u8; 0],
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        pub fn CFRunLoopRun();
        fn CFRunLoopGetMain() -> *mut c_void;
        fn CFRunLoopStop(run_loop: *mut c_void);
    }

    // libdispatch, part of libSystem.
    unsafe extern "C" {
        #[allow(non_upper_case_globals)]
        static _dispatch_main_q: DispatchQueue;
        fn dispatch_async_f(
            queue: *const DispatchQueue,
            context: *mut c_void,
            work: extern "C" fn(*mut c_void),
        );
    }

    /// Stops the main run loop when the work ends, by panic too. Queued on the
    /// main queue rather than called, so a stop that beats the loop's start
    /// still lands.
    pub struct StopMainLoop;

    impl Drop for StopMainLoop {
        fn drop(&mut self) {
            // SAFETY: the main queue is a static that lives for the process.
            unsafe { dispatch_async_f(&raw const _dispatch_main_q, ptr::null_mut(), stop) };
        }
    }

    type Work = Box<dyn FnOnce() + Send>;

    pub fn dispatch(work: Work) {
        let context = Box::into_raw(Box::new(work)).cast::<c_void>();
        // SAFETY: the main queue lives for the process; `run` takes `context` back once.
        unsafe { dispatch_async_f(&raw const _dispatch_main_q, context, run) };
    }

    extern "C" fn run(context: *mut c_void) {
        // SAFETY: `dispatch` leaked exactly this box for this one call.
        let work = unsafe { Box::from_raw(context.cast::<Work>()) };
        work();
    }

    extern "C" fn stop(_: *mut c_void) {
        // SAFETY: runs on the main queue, inside the main run loop.
        unsafe { CFRunLoopStop(CFRunLoopGetMain()) };
    }
}
