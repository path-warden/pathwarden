"""Extract only the issuer failure marker for one operation before pod teardown."""
import re
import subprocess

# Never copy raw pod logs, exception messages, request IDs or HTTP bodies into evidence.
_MARKER = re.compile(
    r'^(?P<timestamp>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z) '
    r'.*?\bworkload_issue_failure op=(?P<operation>wi-issue:[a-f0-9]{64}) '
    r'stage=(?P<stage>signer_lookup|admission|policy_lookup|authorization|signing|release|denial_audit) '
    r'class=(?P<class>already_exists|indeterminate|unavailable|internal)(?=\s|\x1b|$)'
)


def failure_diagnostic(lab, pod, operation):
    try:
        lines = lab.k('logs', pod, '--timestamps', '--since=3m', '--limit-bytes=1048576', timeout=10)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return None  # A log read must not replace the original failed control.
    found = None
    for line in lines.splitlines():
        match = _MARKER.match(line)
        if match and match['operation'] == operation:
            if found is not None:
                return None  # Ambiguous evidence is not a stage witness.
            found = {key: match[key] for key in ('timestamp', 'stage', 'class')}
    return found
