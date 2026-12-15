//! Witness state for register-31 calls. The proof matches frames across execution shards.
use crate::{Instruction, Opcode};
use serde::{Deserialize, Serialize};

/// A shard-local instruction time qualified by its one-based execution shard.
pub type H2Id = (u32, u32);

/// Snapshot immediately before the next instruction. Zero is the empty stack / origin.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct H2Carry {
    pub last: H2Id,
    pub frames: Vec<(H2Id, u32)>,
}

impl H2Carry {
    #[must_use]
    pub fn top(&self) -> H2Id {
        self.frames.last().map_or((0, 0), |f| f.0)
    }

    /// Called only for jump instructions. A missing frame leaves an unmatched receive in AIR.
    pub fn step(&mut self, ins: &Instruction, time: H2Id, link: u32) {
        if ins.op_a == 31 {
            self.frames.push((time, link));
        } else if ins.opcode == Opcode::Jump && ins.op_b == 31 {
            self.frames.pop();
        } else {
            return;
        }
        self.last = time;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h2_nested_across_clock_resets() {
        let call = Instruction::new(Opcode::Jumpi, 31, 100, 0, true, true);
        let ret = Instruction::new(Opcode::Jump, 0, 31, 0, false, true);
        let mut stack = H2Carry::default();
        stack.step(&call, (1, 0), 88);
        stack.step(&call, (2, 0), 88);
        let snapshot = stack.clone();
        stack.step(&ret, (4, 0), 0);
        assert_eq!(stack.top(), (1, 0));
        assert_eq!(snapshot.top(), (2, 0));
        stack.step(&ret, (4, 10), 0);
        assert_eq!(stack.top(), (0, 0));
        assert_eq!(stack.last, (4, 10));
    }
}
