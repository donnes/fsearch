//! Thread priority, the one platform call spread across modules.

#[derive(Clone, Copy)]
pub enum Qos {
    UserInteractive,
    UserInitiated,
    Utility,
}

/// Run the calling thread at `q`.
#[cfg(target_os = "macos")]
pub fn set_qos(q: Qos) {
    let class = match q {
        Qos::UserInteractive => libc::qos_class_t::QOS_CLASS_USER_INTERACTIVE,
        Qos::UserInitiated => libc::qos_class_t::QOS_CLASS_USER_INITIATED,
        Qos::Utility => libc::qos_class_t::QOS_CLASS_UTILITY,
    };
    unsafe { libc::pthread_set_qos_class_self_np(class, 0) };
}

/// Run the calling thread at `q`: Linux has no QoS classes, so background
/// work gets a nicer priority and the rest keeps the default. (On Linux,
/// setpriority's process 0 is the calling thread.)
#[cfg(target_os = "linux")]
pub fn set_qos(q: Qos) {
    if let Qos::Utility = q {
        unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, 10) };
    }
}
