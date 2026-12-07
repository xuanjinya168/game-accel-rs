/// 回退距离达到这个值时，窗口认为发送方重启了序号。
const RESET_DISTANCE: usize = 1024;

/// 零分配的 256 位滑动窗口，用来给 UDP 包去重。
/// 丢掉游戏模式双发或 FEC 产生的重复包。
#[derive(Debug, Default)]
pub struct DedupWindow {
    max_seq: u16,
    bitmap: [u64; 4],
    initialized: bool,
}

impl DedupWindow {
    pub fn new() -> Self {
        Self::default()
    }

    /// `seq` 是新的、应当转发时返回 `true`。
    /// `seq` 是重复的，或太旧（落后超过 255 个包）时返回 `false`。
    pub fn check_and_insert(&mut self, seq: u16) -> bool {
        if !self.initialized {
            self.max_seq = seq;
            self.bitmap = [1, 0, 0, 0];
            self.initialized = true;
            return true;
        }

        let diff = seq.wrapping_sub(self.max_seq) as i16;
        if diff > 0 {
            self.shift_left(diff as usize);
            self.max_seq = seq;
            self.bitmap[0] |= 1;
            true
        } else {
            let offset = (-(diff as i32)) as usize;
            if offset >= RESET_DISTANCE {
                // 往回跳这么远不可能是迟到的副本（双发副本几毫秒内就会到）。
                // 对端重启了序号（NAT 项重建，或 flow_id 被复用）：重新同步，而不是把这条流黑洞掉。
                self.max_seq = seq;
                self.bitmap = [1, 0, 0, 0];
                return true;
            }
            if offset >= 256 {
                return false;
            }
            let word = offset / 64;
            let bit = offset % 64;
            let mask = 1u64 << bit;
            if (self.bitmap[word] & mask) != 0 {
                return false;
            }
            self.bitmap[word] |= mask;
            true
        }
    }

    fn shift_left(&mut self, shift: usize) {
        if shift >= 256 {
            self.bitmap = [0; 4];
            return;
        }
        let word_shift = shift / 64;
        let bit_shift = shift % 64;

        let mut next = [0u64; 4];
        for i in (0..4).rev() {
            if i >= word_shift {
                let src = i - word_shift;
                next[i] = self.bitmap[src] << bit_shift;
                if bit_shift > 0 && src > 0 {
                    next[i] |= self.bitmap[src - 1] >> (64 - bit_shift);
                }
            }
        }
        self.bitmap = next;
    }
}

#[cfg(test)]
mod tests {
    use super::DedupWindow;

    #[test]
    fn dedup_basic_and_out_of_order() {
        let mut w = DedupWindow::new();
        assert!(w.check_and_insert(10));
        assert!(!w.check_and_insert(10)); // 完全重复
        assert!(w.check_and_insert(12));
        assert!(w.check_and_insert(11)); // 乱序到达
        assert!(!w.check_and_insert(11)); // 乱序之后的重复
    }

    #[test]
    fn dedup_wraparound() {
        let mut w = DedupWindow::new();
        assert!(w.check_and_insert(65535));
        assert!(w.check_and_insert(0));
        assert!(w.check_and_insert(1));
        assert!(!w.check_and_insert(65535));
        assert!(!w.check_and_insert(0));
    }

    #[test]
    fn dedup_drops_too_old() {
        let mut w = DedupWindow::new();
        assert!(w.check_and_insert(0));
        assert!(w.check_and_insert(300));
        assert!(!w.check_and_insert(0));
    }

    #[test]
    fn dedup_resyncs_when_peer_restarts_sequence() {
        // 对端 NAT 项被回收后又重建：它的序号从 0 重新开始，我们的窗口还记着 3000。
        // 这条流必须立刻恢复。
        let mut w = DedupWindow::new();
        for s in 0..=3000u16 {
            assert!(w.check_and_insert(s));
        }
        assert!(w.check_and_insert(0), "restarted seq must be accepted");
        assert!(
            !w.check_and_insert(0),
            "duplicates after resync still dropped"
        );
        assert!(w.check_and_insert(1));
        assert!(w.check_and_insert(2));
        assert!(!w.check_and_insert(1));
    }

    #[test]
    fn dedup_half_range_jump_does_not_panic() {
        let mut w = DedupWindow::new();
        assert!(w.check_and_insert(32768));
        assert!(w.check_and_insert(0)); // 差值等于 i16::MIN
    }
}
