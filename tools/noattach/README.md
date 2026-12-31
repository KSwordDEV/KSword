# HVM no-attach validation

`NoAttachLiveProbe.vcxproj` builds only the existing live probe, using fixed
`tools/noattach/x64/Release` objects and the unified `Ksword5.1/x64/Release`
output. Build with x64 MSBuild, HostX64, BelowNormal, and warnings as errors.
Building this target does not run it or build the older offline suites.

Run `--process-gate-vm-confirmed <absolute backend DLL>` only inside the selected
Win10 VM, after verifying that the loaded driver matches the intended frozen
product and exposes VMX, MBEC, and process gate support. The dedicated target
uses an ordinary compiled counter function and a second counter thread; this
mode does not allocate executable memory or inject code. Other existing probe
modes retain their separate historical scenarios and are not part of this run.

The short process scenario covers flag4 OPEN, independent support/scope/sync
bits, PAUSE holding both counters, explicit CONTINUE advancing both, an actual
compiler-emitted four-byte LOCK INC for the primary single-step exception, and
QUERY preserving synchronization qualification. It changes protection on the
owned stopped ordinary text page without changing its bytes, observes STALE,
checks rejection without consuming the stop, restores protection, and removes
the exact breakpoint ID before release. The instruction pattern must match the
actual compiled function; a mismatch fails instead of guessing an offset.

`process_gate_vm_capabilities.py` only reads guest CPU prerequisites. It uses
the existing in-process VIX helper, exports evidence, and rolls back the named
existing snapshot before confirming the VM is off. It never deploys a driver,
starts a target, changes nested virtualization, or changes host boot/network
policy. Its 64-bit VIX SDK is checked before VM startup. Credentials are never
placed on a command line.

On 2026-11-29 the available AMD/VMware ULM environment could not exercise the
Intel VMX/MBEC process gate. Two capability attempts failed in the host helper
before uploading a guest script (an unsupported vmrun subcommand, then a 32-bit
SDK); both were rolled back and ended with zero running VMs. No Gate/Mapping
behavioral PASS is claimed. The corrected helper and the new probe mode are
preparation for a suitable VM, not runtime evidence.
