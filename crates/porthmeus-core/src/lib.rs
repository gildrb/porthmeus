/// Linux signal target in `1..=i32::MAX`, or `0` for zero and out-of-range ids.
/// Zero is rejected because `kill(0, ...)` addresses the caller's own group.
pub fn signal_id(id: u32) -> u32 {
  if id == 0 || id > 2147483647 {
    0
  } else {
    id
  }
}
