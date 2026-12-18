#!/usr/bin/env python3
"""Publish only the verified ARM64 installer, entirely on the CI runner."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import urllib.request


def git(*args, env=None, data=None):
    return subprocess.check_output(['git', *args], env=env, input=data).decode().strip()


def main():
    if os.environ.get('GITHUB_ACTIONS') != 'true':
        raise SystemExit('Runner only: no APK staging on the VPS')
    sha = os.environ['GITHUB_SHA']
    version = os.environ['APP_VERSION']
    assert re.fullmatch(r'\d+\.\d+\.\d+', version), version
    name = f'MSN-GUARD-v{version}-arm64-v8a.apk'
    apk = Path('dist') / name
    assert apk.is_file(), apk
    size = apk.stat().st_size
    digest = hashlib.sha256(apk.read_bytes()).hexdigest()
    # Default GITHUB_TOKEN has contents:write for this opt-in build step only.
    git('fetch', '--depth=1', 'origin', 'apk:refs/remotes/origin/apk')
    old = git('rev-parse', 'refs/remotes/origin/apk')
    index = Path(os.environ['RUNNER_TEMP']) / 'apk-snapshot.index'
    if index.exists():
        index.unlink()
    env = dict(os.environ, GIT_INDEX_FILE=str(index),
               GIT_AUTHOR_NAME='mbm110', GIT_AUTHOR_EMAIL='mbm110@users.noreply.github.com',
               GIT_COMMITTER_NAME='mbm110', GIT_COMMITTER_EMAIL='mbm110@users.noreply.github.com')
    try:
        git('read-tree', '--empty', env=env)
        blob = git('hash-object', '-w', str(apk))
        git('update-index', '--add', '--cacheinfo', f'100644,{blob},{name}', env=env)
        tree = git('write-tree', env=env)
        message = f'APK {version} arm64-v8a\n\nSource: {sha}\nSHA256: {digest}\n'
        commit = git('commit-tree', tree, '-p', old, env=env, data=message.encode())
        # Compare-and-swap: never overwrite an installer pushed by another run.
        git('push', f'--force-with-lease=refs/heads/apk:{old}', 'origin', f'{commit}:refs/heads/apk')
        assert git('ls-remote', 'origin', 'refs/heads/apk').split()[0] == commit
        url = f'https://raw.githubusercontent.com/{os.environ["GITHUB_REPOSITORY"]}/{commit}/{name}'
        with urllib.request.urlopen(url, timeout=120) as response:
            actual = hashlib.sha256()
            count = 0
            while chunk := response.read(1024 * 1024):
                actual.update(chunk)
                count += len(chunk)
        assert (count, actual.hexdigest()) == (size, digest), 'Public APK mismatch'
        print(f'APK_BRANCH_COMMIT={commit}\nSOURCE_SHA={sha}\nAPK={name}\nBYTES={size}\nSHA256={digest}\nPUBLIC_URL={url}')
    finally:
        index.unlink(missing_ok=True)


if __name__ == '__main__':
    main()
