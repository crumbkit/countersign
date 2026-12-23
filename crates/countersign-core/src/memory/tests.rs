use super::{MemoryPasskeys, MemoryRequests};
use crate::limits::Limits;
use crate::testing;

#[tokio::test]
async fn the_memory_requests_store_passes_the_contract() {
    testing::requests_contract(|| MemoryRequests::new(Limits::SLICE_1)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_simultaneous_approvals_produce_one_transition() {
    testing::simultaneous_approvals(|| MemoryRequests::new(Limits::SLICE_1)).await;
}

#[tokio::test]
async fn the_memory_passkeys_store_passes_the_contract() {
    testing::passkeys_contract(MemoryPasskeys::new).await;
}
