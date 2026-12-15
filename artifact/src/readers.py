"""One member at a time. Keys and timestamps never leave memory."""
from collections import defaultdict
from pathlib import Path
import hashlib
import zipfile

import numpy as np

FILES = {
    'winter': ('event_data.zip', '933462393e78ba69bd9e3d8c8b6ab2729151a77f0e968209cfb44cd46c6d4853'),
    'casas': ('rawdata.zip', 'cafa78ba7685322871f6786f55b016d9cccf848b6e06db6e216ac3292e6e73c2')
}


def digest(path):
    with open(path, 'rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def read_member(f, winter, stats):
    """Return one member's channels, encoded as 2*epoch_us + bare_seconds_flag."""
    streams = defaultdict(lambda: defaultdict(bytearray))
    pending = defaultdict(list)

    def convert():
        for (cluster, channel), values in pending.items():
            stamps = np.asarray(values, dtype='S29' if winter else 'S26')
            if winter:
                ns = stamps.astype('datetime64[ns]').view('i8')
                assert np.all(ns % 1000000 == 0)
                data = (ns // 1000) * 2
            else:
                us = stamps.astype('datetime64[us]').view('i8')
                data = 2 * us + (np.char.str_len(stamps) == 19)
            assert np.all(data > 0)
            streams[cluster][channel].extend(data.tobytes())
        pending.clear()

    n = accepted = bare = bare_kept = rejected = bad_state = excluded_family = 0
    if winter:
        assert next(f).strip() == b'datetime_utc,id,country,room,sensor,value'
        for line in f:
            stamp, user, country, room, kind, value = line.rstrip().split(b',')
            assert len(stamp) == 29 and stamp[19:20] == b'.' and stamp[-6:] == b'000000'
            assert user and country and room and kind in (b'door', b'movement')
            assert value in ((b'open', b'close') if kind == b'door' else (b'on',))
            pending[(country, user), (room, kind)].append(stamp)
            n += 1
            if n % 65536 == 0:
                convert()
        accepted = n
    else:
        cache = {}
        for line in f:
            stamp, code, state = line.rstrip().split(b'\t', 2)
            n += 1
            seconds = len(stamp) == 19
            assert seconds or (len(stamp) == 26 and stamp[19] == 46)
            bare += seconds
            key = code, state
            entry = cache.get(key)
            if entry is None:
                if code[:1] not in (b'M', b'D') or not code[1:].isdigit():
                    entry = -2 if code.startswith(b'MA') and code[2:].isdigit() else -1
                elif state not in ((b'ON', b'OFF') if code[:1] == b'M'
                                   else (b'OPEN', b'CLOSE', b'CLOSED')):
                    entry = 0
                else:
                    entry = 1
                cache[key] = entry
                assert len(cache) < 100000
            if entry < 0:
                rejected += 1
                excluded_family += entry == -2
            elif entry == 0:
                bad_state += 1
            else:
                pending[None, code].append(stamp)
                accepted += 1
                bare_kept += seconds
                if accepted % 65536 == 0:
                    convert()
    convert()
    assert n == accepted + rejected + bad_state
    stats.update(members=1, rows=n, accepted=accepted, other_code=rejected,
                 bad_state=bad_state, rejected_MA_digits=excluded_family, whole=bare,
                 whole_accepted=bare_kept, empty_files=int(not streams))
    return streams


def clusters(folder, name, stats, begin=0, end=None):
    fn, expected = FILES[name]
    path = Path(folder) / fn
    assert digest(path) == expected
    winter = name == 'winter'
    with zipfile.ZipFile(path) as archive:
        members = [i for i in archive.infolist() if not i.is_dir()]
        assert len(members) == (1 if winter else 49)
        for k, item in enumerate(members[begin:end], begin+1):
            with archive.open(item) as f:
                groups = read_member(f, winter, stats)
            while groups:
                channels = groups.popitem()[1]
                yield channels
                assert not channels
            if k % 5 == 0 or k == len(members):
                print(name, 'members read', k, '/', len(members), 'rows', stats['rows'], flush=True)
