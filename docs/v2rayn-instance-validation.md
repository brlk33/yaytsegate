# Windows v2rayN validation

Base `623413293db6bee70d56150b3f1cf8b635ef7656`. Compared with `yaytsegate-v1.21.2-rc.1` (`8b76f2b`). The RC routing, exact-path blocking, direct-interface, cold-cache and Xray validation tests exposed regressions on main. Those changes are included here. The RC update code and lab installer are excluded. The internal version remains 1.21.2 so the existing downgrade prevention accepts a test install over the RC.

## Instance evidence

- Upstream [AppManager.InitApp](https://github.com/2dust/v2rayN/blob/7.25.6/v2rayN/ServiceLib/Manager/AppManager.cs#L63-L73) sets the process flag on write failure. [Utils](https://github.com/2dust/v2rayN/blob/7.25.6/v2rayN/ServiceLib/Common/Utils.cs#L1127-L1245) handles WinGet, guiTemps, StartupPath, guiConfigs and bin. [CoreManager](https://github.com/2dust/v2rayN/blob/7.25.6/v2rayN/ServiceLib/Manager/CoreManager.cs#L26-L36) copies cores to the per-user folder. [App.OnStartup](https://github.com/2dust/v2rayN/blob/7.25.6/v2rayN/v2rayN/App.xaml.cs#L24-L34) signals a named event on a second launch.
- In Windows Sandbox, the official 7.25.6 Windows x64 archive was verified against its published SHA-256. Two disposable databases had distinct selected IDs. A Start menu shortcut launched the app with its per-user flag, a different working directory and no arguments. The baseline read the portable ID. The patched backend identified the per-user ID and the per-user Xray child owning 13108. Opening the existing window signalled the same process. Changing the server with the real v2rayN UI changed the ID and core PID without replacing the GUI. A cold launch from the backend used the EXE directory and the selected per-user store.
- The guest account was elevated. Token denial, ambiguous processes and UAC refusal use fixtures. Different actual elevation levels and a normal non-admin user session still require validation. Both paths were observed in the guest, not on the affected machine.
- A 20-iteration sample on this guest measured an adjacent store lookup at 0.02 ms before the fix and about 7 ms with live process checks. This is a correctness cost. The UI polling interval is unchanged. No general startup speedup is claimed.
- Old country entries had only an ID, country and time offset. They cannot establish an exit for the current route. No country was inferred from a profile label. The original Sweden result remains unexplained.

## Controlled traffic

Compile `cargo build --locked --example instance_lab` under `core`. Use a disposable guest with synthetic profiles only. In an isolated fixture directory set `YG_ISOLATED_LAB=1`, put the selected directory in `v2ray-path.txt` and use the standard routing and block list files. The example uses the production policy and live hooks. Its first output is the local HTTP proxy port. Send `refresh` on stdin after changing rules to close existing connections and read the verified inbound. Close stdin to stop.

Two distinct local TCP receivers recorded one-byte application probes. The proxy receiver used a disposable SOCKS5 backend behind the actual v2rayN Xray. Test names were mapped to loopback in the guest for direct reception and restored afterwards.

| Case | Observation |
| --- | --- |
| Ozon DIRECT | ozon.ru, ir.ozone.ru, cdn.ozone.ru and cdn1.ozone.ru reached the direct receiver |
| ChatGPT VPN | chatgpt.com reached only the proxy receiver |
| Explicit network block for test EXE | Both requests refused by the gate, no new receiver data |
| Xray terminated | ChatGPT refused, Ozon still direct, no direct ChatGPT observation |
| Replacement listener on the old port | Python backend reported no verified port |
| Native TUN | singbox_tun selected by Windows for the IPv4 test destination. Proxied and unproxied probes reached the controlled receiver and adapter counters advanced |
| sing-box killed or omitted during startup | No verified TUN despite enabled setting |

The TUN test used fixture callbacks and a fixed synthetic exit value for the address comparison. The Windows route queries, counters, TCP traffic and core processes were real. The endpoint tests establish path selection in the lab only. They do not measure independent public IPs, real page rendering, DNS leakage, routed IPv6 or physical uplink changes. Sandbox had no IPv6 default route. A cloud browser runs outside the client. No working profile, subscription or production credentials are required.

## Checks and boundaries

- In the guest, `python -B -X utf8 -X faulthandler -m unittest discover -v` ran 592 tests. 591 passed and one UAC test skipped under the elevated token. A separate refusal test used a simulated Windows cancellation. The suite ran on the implementation before the metadata-only RC version alignment. An earlier Qt abort while warming UI imports was observed again on the original code path. Page imports now stay off the discovery thread. The clean rerun completed.
- `cargo test --locked --no-run --message-format=json` compiled the test executables. Running those executables in the guest with `--test-threads=1` passed 62 tests. Rust loopback integration covers two distinct executables, repeated tunnel losses and a controlled sink.
- The guest Ethernet adapter was restarted while Xray was down. ChatGPT remained blocked at the gate and the store asset still reached DIRECT. A fresh client launch restored proxy delivery and the direct asset path. This is a single virtual adapter restart. It does not substitute for switching between two physical uplinks.
- `python build_windows.py` built the unsigned installer from `e0c5982513ed`. The app and core hashes matched the installed files. Both the RC and test installers passed `--verify`. For the in-place check we staged a disposable RC task and installation record with the RC's internal version. The interactive test installer upgraded it and the scheduled background worker pointed to the new binary. Both databases, both settings files, two selection files and the routing rules retained identical SHA-256 values.
- The v2rayN Windows task was registered and started in the guest. The upgraded Rust worker and Python client agreed on the live profile before and after a native switch without restarting the GUI. A repeat task request did not create a duplicate. One sample of the new worker used 0.50 CPU seconds over its first 36 seconds. This is not a comparative benchmark.
- There was no independent public receiver for DNS or dual-stack leakage. Do not merge on this evidence alone. Remaining checks include separate public egress, live DNS and routed IPv6 across failure, a real uplink change, and mixed-token Windows sessions. No release or update channel change is part of this PR.
