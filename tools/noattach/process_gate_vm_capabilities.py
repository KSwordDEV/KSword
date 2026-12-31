"""Read Win10 VM CPU prerequisites, export evidence, then restore its snapshot.

This entry point never deploys/loads a driver or starts a no-attach target.
Credentials use the existing in-process VIX helper, never a command line.
"""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from datetime import datetime, timezone

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ksword_cli_vm import Guest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vmx', required=True)
    parser.add_argument('--snapshot', required=True)
    parser.add_argument('--evidence', required=True)
    parser.add_argument('--dll', default='C:/Program Files (x86)/VMware/VMware VIX/Workstation-16.0.0/64bit/vix.dll')
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    vmx = Path(args.vmx).resolve()
    if not vmx.is_relative_to(Path('E:/VMs').resolve()) or vmx.parent.name != 'Windows10-20H2':
        raise RuntimeError('Only the selected E:/VMs Win10 guest is authorized')
    evidence = Path(args.evidence).resolve()
    evidence.mkdir(parents=True, exist_ok=False)
    vmrun = Path('D:/Software/Vmware/vmrun.exe')
    transcript = []

    def save(name, value):
        (evidence / name).write_text(json.dumps(value, indent=2, ensure_ascii=False), encoding='utf-8')

    def command(arguments, timeout=60):
        result = subprocess.run([str(vmrun), *arguments], capture_output=True, timeout=timeout)
        transcript.append({'arguments': arguments, 'exitCode': result.returncode,
                           'stdout': result.stdout.decode(errors='replace'),
                           'stderr': result.stderr.decode(errors='replace')})
        save('vmrun.json', transcript)
        if result.returncode:
            raise RuntimeError('vmrun command failed: ' + arguments[0])
        return result.stdout.decode(errors='replace')

    if 'Total running VMs: 0' not in command(['list']):
        raise RuntimeError('A VM is already running; no VM mutation performed')
    snapshots = command(['listSnapshots', str(vmx)])
    if args.snapshot not in snapshots.splitlines():
        raise RuntimeError('Requested rollback snapshot is absent')
    vmx_text = vmx.read_text(encoding='utf-8')
    driver = root / 'Ksword5.1/x64/Release/KswordARK.sys'
    driver_hash = hashlib.sha256(driver.read_bytes()).hexdigest().upper()
    if driver_hash != '94E382083F3F06FA70A1167A36E569359EA844C94482078ED022B2593CC0F38E':
        raise RuntimeError('Frozen formal driver hash mismatch; no VM mutation performed')
    # Reject a wrong-architecture SDK before starting a VM.
    with os.add_dll_directory(str(Path(args.dll).parent)):
        sdk = ctypes.CDLL(args.dll)
        getattr(sdk, 'VixVM_WaitForToolsInGuest')
    save('inputs.json', {'recordedAt': datetime.now(timezone.utc).isoformat(), 'vmx': str(vmx),
                         'snapshot': args.snapshot, 'formalDriverSha256': driver_hash,
                         'driverDeployed': False,
                         'vmxCpuSettings': [line for line in vmx_text.splitlines()
                                            if line.split(' = ')[0] in ('numvcpus', 'cpuid.coresPerSocket', 'vhv.enable', 'firmware', 'guestOS')]})
    started = False
    failure = None
    cleanup_errors = []
    guest = None
    try:
        # Mark ownership before start, so an uncertain start result still triggers cleanup.
        started = True
        command(['start', str(vmx), 'nogui'], timeout=45)
        guest = Guest(args.dll, str(vmx), 'Administrator', '', tools_timeout=60)
        script = root / 'tools/noattach/Read-ProcessGateGuestCapabilities.ps1'
        guest_script = r'C:\Windows\Temp\KSwordProcessGateCapabilities.ps1'
        guest_output = r'C:\Windows\Temp\KSwordProcessGateCapabilities.json'
        guest.copy(str(script), guest_script)
        exit_code = guest.run(r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe',
                              '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' + guest_script + ' -OutputPath ' + guest_output,
                              timeout=30)
        save('guest-exit.json', {'exitCode': exit_code})
        if exit_code:
            raise RuntimeError('Guest read-only capability script failed')
        guest.copy(str(evidence / 'guest-capabilities.json'), guest_output, upload=False)
    except Exception as error:
        failure = repr(error)
    finally:
        if guest:
            guest.close()
        if started:
            # Export precedes rollback. Never alter nested virtualization or host boot policy.
            try:
                command(['stop', str(vmx), 'soft'], timeout=45)
            except Exception as error:
                cleanup_errors.append('soft stop: ' + repr(error))
            try:
                command(['revertToSnapshot', str(vmx), args.snapshot], timeout=60)
            except Exception as error:
                cleanup_errors.append('rollback: ' + repr(error))
            try:
                running = command(['list'])
                if str(vmx).lower() in running.lower():
                    command(['stop', str(vmx), 'soft'], timeout=45)
                    running = command(['list'])
                if str(vmx).lower() in running.lower():
                    cleanup_errors.append('selected guest is still running')
            except Exception as error:
                cleanup_errors.append('final running list: ' + repr(error))
        save('result.json', {'failure': failure, 'cleanupErrors': cleanup_errors,
                             'driverLoaded': False, 'targetStarted': False,
                             'behavioralAcceptance': 'NOT_EXERCISED',
                             'exportedCapabilities': (evidence / 'guest-capabilities.json').exists()})
    if failure or cleanup_errors:
        raise RuntimeError(json.dumps({'failure': failure, 'cleanupErrors': cleanup_errors}))
    print('CAPABILITIES_EXPORTED; BEHAVIOR_NOT_EXERCISED; GUEST_ROLLED_BACK_AND_OFF')


if __name__ == '__main__':
    main()
