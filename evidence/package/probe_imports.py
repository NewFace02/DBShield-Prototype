from pathlib import Path
import importlib, json, sys
root = Path.cwd().resolve()
sys.path[:0] = [str(root / 'project'), str(root)]
origins = {}
for name in ('dbshield.roles', 'dbshield.multiclient', 'dbshield.split', 'dbshield.record_identity',
             'primitive.crypto', 'primitive.sme', 'primitive.SCEMM', 'lake.lake', 'lake.rows'):
    module = importlib.import_module(name)
    origins[name] = Path(module.__file__).resolve().relative_to(root).as_posix()
import coincurve
report = dict(package_modules=origins, native_library=str(Path(coincurve.__file__).resolve()),
              source_workspace_imports=False)
Path('evidence/package/import-origins.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
print(json.dumps(report, indent=2))
