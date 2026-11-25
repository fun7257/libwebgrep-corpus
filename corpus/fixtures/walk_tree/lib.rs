pub const TAG: &str = "WALK_TREE_NEEDLE";
pub fn compute_checksum(buf: &[u8]) -> u64 {
    buf.iter().fold(0u64, |acc, &b| acc.wrapping_mul(31).wrapping_add(b as u64))
}
