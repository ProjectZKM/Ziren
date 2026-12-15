use crate::{
    events::{LinuxEvent, PrecompileEvent},
    syscalls::{Syscall, SyscallCode, SyscallContext},
    ExecutionError, Register, INPUT_FLOOR,
};

pub(crate) struct SysMmapSyscall;

pub const PAGE_ADDR_SIZE: usize = 12;
pub const PAGE_ADDR_MASK: usize = (1 << PAGE_ADDR_SIZE) - 1;
pub const PAGE_SIZE: usize = 1 << PAGE_ADDR_SIZE;

fn align_size(size: u32) -> Result<u32, ExecutionError> {
    if size & (PAGE_ADDR_MASK as u32) == 0 {
        return Ok(size);
    }

    let aligned = size
        .checked_add(PAGE_SIZE as u32 - (size & (PAGE_ADDR_MASK as u32)))
        .ok_or(ExecutionError::InvalidSyscallArgs())?;
    Ok(aligned)
}

/// Whether a mapping of `size` bytes at `base` ends below [`INPUT_FLOOR`], the
/// ceiling of every heap: the input region and the stack lie above it. The
/// chip checks the same with the top bytes of `base`, `size` and their sum.
pub(crate) fn below_input_region(base: u32, size: u32) -> bool {
    base < INPUT_FLOOR && size < INPUT_FLOOR && base + size < INPUT_FLOOR
}

impl Syscall for SysMmapSyscall {
    fn num_extra_cycles(&self) -> u32 {
        0
    }

    fn execute(
        &self,
        rt: &mut SyscallContext,
        syscall_code: SyscallCode,
        a0: u32,
        a1: u32,
    ) -> Result<Option<u32>, ExecutionError> {
        let start_clk = rt.clk;
        let size = align_size(a1)?;
        let base = if a0 == 0 { rt.rt.register(Register::HEAP) } else { a0 };
        if !below_input_region(base, size) {
            return Err(ExecutionError::InvalidSyscallArgs());
        }

        let a3_record = rt.rw_traced(Register::A3, 0);

        let (v0, write_records) = if a0 == 0 {
            let v0 = rt.rt.register(Register::HEAP);
            let w_record = rt.rw_traced(Register::HEAP, v0.wrapping_add(size));
            (v0, vec![a3_record, w_record])
        } else {
            (a0, vec![a3_record])
        };

        let shard = rt.current_shard();
        let event = PrecompileEvent::Linux(LinuxEvent {
            shard,
            clk: start_clk,
            a0,
            a1,
            v0,
            syscall_code: syscall_code.syscall_id(),
            read_records: vec![],
            write_records,
            local_mem_access: rt.postprocess(),
        });
        let syscall_event =
            rt.rt.syscall_event(start_clk, None, rt.next_pc, syscall_code.syscall_id(), a0, a1);
        rt.add_precompile_event(SyscallCode::SYS_LINUX, syscall_event, event);
        Ok(Some(v0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_align_size_preserves_aligned_values() {
        assert_eq!(align_size(0x2000).unwrap(), 0x2000);
    }

    #[test]
    fn test_align_size_rounds_up_misaligned_values() {
        assert_eq!(align_size(0x1001).unwrap(), 0x2000);
    }

    #[test]
    fn test_align_size_rejects_overflow() {
        assert!(matches!(align_size(0xFFFF_F001), Err(ExecutionError::InvalidSyscallArgs())));
    }
}
