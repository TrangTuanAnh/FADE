"""Run FADE on one project of the final split and compare the answers with the recorded results.

Downloads the project's Git history (about 10 MB for quic-go; source files are fetched on demand), asks FADE
whether each release still contains the fix of each advisory, and prints one line per (release, advisory) pair.
History evidence is off, as in Table 5.

usage: python -I artifact/run_example.py [project]      project defaults to quic-go/quic-go
"""
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DS = os.path.join(ROOT, 'dataset')
sys.path[:0] = [os.path.join(ROOT, 'code', 'oracles', 'fade'), os.path.join(ROOT, 'code', 'bench')]
import s07_fork_fix as ff  # noqa: E402
from evaluate import TO_LABEL, load_entries  # noqa: E402

NAMES = {'vuln': 'vulnerable', 'safe': 'safe', 'unknown': 'unknown'}


def load(*parts):
    with open(os.path.join(DS, *parts), encoding='utf-8') as f:
        return json.load(f)


def fetch(repo, url):
    """Commits and trees of every branch and tag; file contents are fetched on demand."""
    if not os.path.isdir(repo):
        subprocess.run(['git', 'init', '-q', '--bare', repo], check=True)
        for key, value in (('core.repositoryformatversion', '1'), ('core.longpaths', 'true'), ('remote.up.url', url),
                           ('remote.up.fetch', '+refs/heads/*:refs/remotes/up/*'), ('remote.up.promisor', 'true'),
                           ('remote.up.partialclonefilter', 'blob:none'), ('extensions.partialclone', 'up')):
            subprocess.run(['git', '-C', repo, 'config', key, value], check=True)
    p = subprocess.run(['git', '-C', repo, 'fetch', '-q', '--filter=blob:none', '--tags', 'up'],
                       capture_output=True, text=True, encoding='utf-8', errors='replace')
    # On Windows, git reports an error for branches that differ only in case; the tags are complete all the same.
    if p.returncode and not subprocess.run(['git', '-C', repo, 'tag'], capture_output=True).stdout.strip():
        sys.exit('git fetch failed: ' + p.stderr.strip())


def main():
    project = sys.argv[1] if len(sys.argv) > 1 else 'quic-go/quic-go'
    slug = project.replace('/', '_', 1)
    split = load('splits', 'final.json')
    items = [x for x in split if x['slug'] == slug]
    if not items:
        sys.exit('unknown project, choose one of: ' + ', '.join(sorted({x['slug'].replace('_', '/', 1) for x in split})))
    recorded = {(r['advisory'], r['path'], r['tag']): r['label'] for r in load('results', 'final_n12.json')['rows']}
    entries = load_entries(os.path.join(DS, 'vulndb'))

    print(f'Downloading the history of {project} ...', flush=True)
    os.makedirs(ff.NET, exist_ok=True)
    repo, start = os.path.join(ff.NET, slug + '.git'), time.time()
    fetch(repo, f'https://github.com/{project}.git')
    print(f'Done in {time.time() - start:.0f} s.\n')

    sigs, right, wrong, same = {}, 0, 0, 0
    ff._CFG.ancestry = False
    print(f'{"release":<12}{"advisory":<16}{"FADE":<12}label')
    for it in items:
        sha = ff.verify_commit(repo, it['tag'])
        commit = {'sha': sha, 'ancestry_base': it['tag'], 'remote': 'up'}
        rec = ff.analyse_pair(repo, entries[it['advisory']], it['path'], commit, sigs) if sha else {}
        label = TO_LABEL.get(rec.get('verdict'), 'unknown')
        right += label == it['truth']
        wrong += label not in (it['truth'], 'unknown')
        same += label == recorded[it['advisory'], it['path'], it['tag']]
        print(f'{it["tag"]:<12}{it["advisory"]:<16}{NAMES[label]:<12}{NAMES[it["truth"]]}', flush=True)
    n = len(items)
    print(f'\n{right} correct, {wrong} wrong, {n - right - wrong} unknown of {n} pairs; '
          f'{same}/{n} equal to the recorded results')
    sys.exit(0 if same == n else 1)


if __name__ == '__main__':
    main()
