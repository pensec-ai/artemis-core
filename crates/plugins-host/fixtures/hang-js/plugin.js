// Tier A fixture for the independent host-side call-timeout test.
//
// `hang.callslow` calls a host tool (`slow.op`) whose test implementation never
// returns. The host bridge drives that call by BLOCKING the interpreter thread
// (handle.block_on), so QuickJS never regains control and its interrupt-handler
// watchdog can't fire. Only the independent host-side timeout around
// `call_guest_tool` can unblock the caller — proving a wedged interpreter can't
// make a caller await forever.

artemis.registerTool({
  name: "hang.callslow",
  description: "Call a host tool that never returns (host-timeout test).",
  tier: "low",
  handler: () => artemis.callTool("slow.op", {}),
});
