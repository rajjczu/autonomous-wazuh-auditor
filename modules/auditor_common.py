"""Local primitives. No network access, secrets or commands from external data."""
import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile

BASE = Path('/opt/wazuh-auditor')
VERSION = '2.5.0'

def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()

def canonical(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode()

def sha(data):
    return hashlib.sha256(data).hexdigest()

def safe_dir(path, restrict=True):
    path = Path(path)
    for p in [path, *path.parents]:
        if p.is_symlink():
            raise ValueError('SYMLINK_DIRECTORY')
    existed=path.exists()
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if (restrict or not existed) and path.stat().st_mode&0o777!=0o700:
        path.chmod(0o700)
    return path

def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def atomic(path, obj, raw=False, mode=0o600, owner=None):
    path = Path(path)
    safe_dir(path.parent,restrict=False)
    if path.is_symlink():
        raise ValueError('SYMLINK_FILE')
    payload = obj if raw else canonical(obj) + b'\n'
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.'+path.name+'-')
    try:
        os.fchmod(fd, mode)
        if owner is not None:os.fchown(fd,*owner)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        fsync_dir(path.parent)
    finally:
        Path(tmp).unlink(missing_ok=True)

def read_json(path, limit=8*1024*1024):
    path = Path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        raw = stream.read(limit+1)
    if len(raw) > limit:
        raise ValueError('INPUT_TOO_LARGE')
    return json.loads(raw)

@contextlib.contextmanager
def locked(path):
    path = Path(path)
    safe_dir(path.parent)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'a+') as stream:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield stream

def ident(value):
    if not isinstance(value, str) or not re.fullmatch(r'[a-z0-9][a-z0-9_-]{7,79}', value):
        raise ValueError('INVALID_ID')
    return value

def relative_xml(value):
    if not isinstance(value, str) or not re.fullmatch(r'etc/(rules|decoders)/[A-Za-z0-9_.-]+\.xml', value):
        raise ValueError('UNSAFE_CANDIDATE_PATH')
    return value

def digest(value):
    if not isinstance(value, str) or not re.fullmatch('[0-9a-f]{64}', value):
        raise ValueError('INVALID_DIGEST')
    return value

def manifest_hash(manifest):
    # Approval/test state is stored separately and never changes approved content.
    return sha(canonical(manifest))

def configuration_fingerprint(root=Path('/var/ossec')):
    # Hash private configuration locally; never return its values or copy it to the lab.
    result={}
    for relative in ('etc/ossec.conf','etc/internal_options.conf','etc/local_internal_options.conf'):
        path=root/relative
        if path.is_symlink():raise ValueError('SYMLINK_CONFIGURATION')
        if not path.exists():result[relative]=None;continue
        if path.stat().st_size>4*1024*1024:raise ValueError('CONFIGURATION_TOO_LARGE')
        result[relative]=sha(path.read_bytes())
    return result
