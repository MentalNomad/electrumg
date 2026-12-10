#!/usr/bin/env python3
"""Reject desktop builders with outdated Docker registry/TLS security fixes."""

import argparse
import json
import re
import subprocess


def fixed_go_runtime(version):
    match = re.fullmatch(r'go(\d+)\.(\d+)\.(\d+)(?:\s+X:\S+)?', version or '')
    if match is None:
        return False
    major, minor, patch = map(int, match.groups())
    return ((major, minor) > (1, 27)
            or (major, minor) == (1, 27) and patch >= 3
            or (major, minor) == (1, 26) and patch >= 10)


def fixed_docker_release(version):
    match = re.fullmatch(r'(\d+)\.(\d+)\.(\d+)', version or '')
    return match is not None and tuple(map(int, match.groups())) >= (29, 9, 2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--docker', default='docker', help='Docker client executable')
    arguments = parser.parse_args()
    try:
        result = subprocess.run(
            [arguments.docker, 'version', '--format', '{{json .}}'],
            check=True, text=True, capture_output=True, timeout=30,
        )
        versions = json.loads(result.stdout)
        for component in ('Client', 'Server'):
            release = versions[component]['Version']
            if not fixed_docker_release(release):
                raise ValueError(f'Docker {component} release {release!r} predates 29.9.2')
            version = versions[component]['GoVersion']
            if not fixed_go_runtime(version):
                raise ValueError(f'Docker {component} embeds unsupported TLS runtime {version!r}')
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as error:
        raise SystemExit(
            f'Docker security preflight failed: {error}. Use a verified client AND daemon '
            'at 29.9.2 or later with Go 1.26.10, 1.27.3 or a later fixed stable release; '
            'removing CA roots alone does not establish the runtime fix.'
        ) from error
    print('Docker client/daemon include the required registry and Go TLS security fixes.')


if __name__ == '__main__':
    main()
