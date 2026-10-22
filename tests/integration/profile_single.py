"""Separate instrumented replay of the original single-user performance driver.

Same original workload and code; timings are diagnostic, not benchmark scores.
All counters stay in memory until each runtime phase closes. No values are logged.
"""
from pathlib import Path
import json
import runpy
import subprocess
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT/'project')]
from benchmark_support import Timings
from profile_runtime import diagnostic_launch, install_client
from deploy.gramine import runtime


def main():
    driver = Path(__file__).with_name('gramine_perf.py')
    collector = Timings()
    install_client(collector)
    original_runtime = runtime.DirectRuntime

    class ProfiledRuntime(original_runtime):
        def __init__(self, **options):
            self.profile_saved = False
            with diagnostic_launch(options['output']) as host_argv:
                super().__init__(**dict(options,host_argv=host_argv))

        def close(self, graceful=True):
            if graceful and not self.profile_saved and self.process is not None and self.process.poll() is None:
                profile = dict(client=collector.report(),worker=self.status()['test_diagnostic_timing'])
                (self.output/'diagnostic.json').write_text(json.dumps(profile,indent=2)+'\n')
                self.profile_saved = True
            return super().close(graceful=graceful)

    execute = subprocess.run
    def phase_command(argv, *pos, **kw):
        is_phase = len(argv)>2 and argv[2] == str(driver) and '--phase' in argv
        if is_phase:
            argv = list(argv); argv[2] = str(Path(__file__).resolve())
        completed = execute(argv,*pos,**kw)
        if is_phase and completed.returncode == 0:
            result = json.loads(completed.stdout)
            folder = Path(kw['env']['DBSHIELD_PERF_STATE'])/f'runtime{result["phase"]}'
            result['diagnostic'] = json.loads((folder/'diagnostic.json').read_text())
            for line in (folder/'host.stderr').read_text().splitlines():
                if line.startswith('DBSHIELD_TIMING '):
                    result['diagnostic']['host'] = json.loads(line.split(' ',1)[1])
            if 'host' not in result['diagnostic']:
                raise RuntimeError('Host diagnostic summary missing')
            completed.stdout = json.dumps(result)+'\n'
        return completed

    with patch.object(runtime,'DirectRuntime',ProfiledRuntime), patch.object(subprocess,'run',side_effect=phase_command):
        runpy.run_path(str(driver),run_name='__main__')
    if '--output' in sys.argv:
        path = Path(sys.argv[sys.argv.index('--output')+1])
        document = json.loads(path.read_text())
        document.update(diagnostic_run=True,benchmark_score=False,
                        profile_scope='original single-user 9000 + 500 + restart + 500 workload')
        path.write_text(json.dumps(document,indent=2)+'\n')


if __name__ == '__main__':
    main()
