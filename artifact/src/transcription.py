"""Compare table cells to the local TeX inputs without invoking TeX."""
import re
from hashlib import sha256

from common import CONFIG, ROOT, load
from replay import OFFSETS


def cells(latex):
    out = []
    for line in latex.splitlines():
        if '&' not in line:
            continue
        row = line.split(r'\\')[0].replace(r'\%', '%').replace('$', '').replace('---', '-')
        out.append([v.strip() for v in row.split('&')])
    return out


def check(folder):
    names = ('paper.tex', 'supplement.tex', 'choice.tex', 'IEEEtran.cls')
    actual = ''.join(f'{sha256((folder/name).read_bytes()).hexdigest()}  {name}\n' for name in names)
    for version, manifest in [('revised', 'sources.sha256'), ('original', 'sources-original.sha256')]:
        if actual == (ROOT / manifest).read_text(encoding='ascii'):
            break
    else:
        raise ValueError('Unrecognized or mixed source version')
    paper, supp, figure = [(folder/f).read_text(encoding='utf-8')
                           for f in ('paper.tex', 'supplement.tex', 'choice.tex')]
    tabs = [cells(s.split(r'\end{tabular*}')[0]) for s in paper.split(r'\begin{tabular*}')[1:]]
    assert list(map(len, tabs)) == [7, 7, 17, 5, 6]
    first, grid, third, fourth, fifth = [tab[1:] for tab in tabs]
    assert [r[0] for r in first] == ['Timer', 'Minimum idle', 'Minimum idle',
                                      'Padded control', 'Full cap', 'Full cap']
    assert [[v[1].rstrip('%'), *v[2:]] for v in first] == [r[1:] for r in load('table_I')[1:]]
    assert [[v[0], d, *c.split(' / ')] for v in grid
            for d, c in zip(['0', '1/20', '1/10'], v[1:], strict=True)] == load('table_II')[1:]
    names = ['Common tokens', 'Cyclic', 'Updates', 'Minimum idle', 'Padded control',
             'Full cap', 'Fixed rate', 'Binary Queue', 'Binary DPS', 'Queue', 'DPS',
             'Queue', 'DPS', 'Queue', 'DPS', 'Capped NED']
    assert all(v[0].startswith(n) for v, n in zip(third, names, strict=True))
    assert [v[2:] for v in third] == [r[1:] for r in load('table_III')[1:]]
    assert fifth[0][2:8] == list(map(str, OFFSETS))
    for i, (row, v) in enumerate(zip(fourth, fifth[1:], strict=True)):
        source = 'Winterberger' if i < 2 else 'CASAS'
        selection = 'Pairs + singles' if i % 2 else 'Pairs'
        assert row[:2] == [source if i % 2 == 0 else '', selection]
        assert v[:2] == [source, selection]
        iv, vv = load('table_IV')[i+1], load('table_V')[i+1]
        assert iv[:2] == vv[:2] == ['winter' if i < 2 else 'casas', 'V' if i % 2 else 'P']
        assert [*row[2:4], row[4].rstrip('%')] == iv[2:]
        assert [*v[2:8], *v[8].split('--'), *v[9:]] == vv[2:]
    phase = supp.split(r'\section{Flexible Caps')[1].split(r'\end{tabular*}')[0]
    assert cells(phase)[1:] == load('flexible')[1:]
    masks = re.findall(r'(\d+) & \\texttt\{([0-9A-F]{8})\} & ([\d, ]+)', supp)
    assert [word for _, word, _ in masks] == CONFIG['words']
    for i, word, slots in masks:
        assert CONFIG['words'][int(i)] == word
        assert [j for j in range(32) if int(word, 16) >> j & 1] == list(map(int, slots.split(', ')))
    assert ''.join(re.findall(r'\\mathtt\{([0-9]{10})\}', supp)) == CONFIG['first']
    fields = ('queue_tv', 'dps_tv', 'queue_idle', 'dps_idle', 'queue_refit')
    assert [int(r) for r in re.findall(r'\b\d{12}\b', supp)] == sum((CONFIG[f] for f in fields), [])
    assert CONFIG['dps_refit_gamma'] in supp
    labels = {}
    for line in figure.splitlines():
        if r'\makebox' in line:
            m = re.match(r'\\put\([0-9.]+,([0-9.]+)\).*\{([0-9.]+)\}\}$', line.replace(r'\color{ink}', ''))
            if m and 0 < float(m[1]) < 100:
                labels.setdefault(m[1], []).append(m[2])
    expected = []
    for h, b0, b, t0, t1, ms, reduced in load('figure_1')[1:]:
        expected.append([h, b, t0, ms] if b0 == b else [h, b0, b, t0, t1, reduced, ms])
    assert list(labels.values()) == expected
    for term in ('105 universal', '8,970,390', '213/224', '667/840', '293/336', '241/240',
                 '1917/2240', '0.01048', '7.916', '483/4960'):
        assert term in paper
    print(f'PASS {version} source digests, Tables I-V (6, 6, 16, 4, 4 rows), Fig. 1 labels, '
          'phase counts, masks, slots, 30 indices and model parameters.')
