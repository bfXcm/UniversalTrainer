//! 自研 x86_64 Detour 与指令重定位引擎。
//!
//! 提供基于 iced-x86 的指令边界探测、RIP 相对寻址识别、跳板重编码与安全 Detour 挂钩生命周期管理。

pub mod decoder;
pub mod patch;
pub mod relocator;
pub mod trampoline;

pub use decoder::{DecodeError, DecodedInstruction, InstructionDecoder, Preamble};
pub use patch::{DetourPatcher, HookState, PatchError, ScopedThreadSuspender};
pub use relocator::{
    InstructionRelocator, RelocatedBlock, RelocationError, RelocationMapping, RelocationReport,
    RelocationType,
};
pub use trampoline::{AllocatedTrampoline, TrampolineError, TrampolineManager};
