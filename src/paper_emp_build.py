"""Build the unmodified EMP release translation units used in this study."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess, tarfile, argparse, os

TAG = 'v1.0.0-alpha.1'
SOURCES = {
    'emp-tool': ('97f335927dd7d38caaf5e80d93fca70edddd5423',
                 '78e452f678ec50761626b3a990733bacd989349c1e9b2b2fa1b747807e0fe693'),
    'emp-ot': ('03acb042b98e82fd5fd0da33babd44801f8ec082',
               'ade7ae464cd1fd9b90638ab4626ebae68bef495107ff84240483f4c6c96ba444'),
}
SOURCE=Path(__file__).resolve().parent
HERE=SOURCE.parent
LIB=HERE/'build/unified/emp_baselines.so'
SERIES=LIB.with_name('emp_series.so')
FLAGS=['-std=c++20','-O3','-DNDEBUG','-march=native','-pthread','-fPIC','-shared',
       '-Wno-ignored-attributes','-Wl,--no-undefined']

def build(folder,series=False):
    LIB.parent.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory() as staging:
        for name,(commit,digest) in SOURCES.items():
            src=folder/f'{name}-{TAG}.tar.gz'
            if sha256(src.read_bytes()).hexdigest()!=digest:
                raise ValueError(f'Unexpected archive digest for {name}')
            with tarfile.open(src) as tar:
                if tar.pax_headers.get('comment')!=commit:
                    raise ValueError(f'Unexpected revision for {name}')
                tar.extractall(staging,filter='data')
        tool,ot=(Path(staging)/(name+'-'+TAG[1:]) for name in SOURCES)
        # Tagged source defaults (SHA256, native x86 ISA, no generated tuning header).
        sources=[SOURCE/'paper_emp.cpp',tool/'emp-tool/runtime/crypto/ec.cpp',
                 ot/'emp-ot/ot_extension/iknp.cpp',
                 ot/'emp-ot/ot_extension/softspoken/softspoken.cpp']
        target=SERIES if series else LIB
        if series:
            sources[0]=SOURCE/'paper_emp_series.cpp'
            sources.extend(ot/'emp-ot/ot_extension/ferret'/s for s in ('ferret.cpp','silent_ferret.cpp'))
        subprocess.run([os.environ.get('CXX','g++'),*FLAGS,'-I'+str(tool),'-I'+str(ot),
                        *sources,'-lssl','-lcrypto','-o',target],check=True)
        print('Built',target,sha256(target.read_bytes()).hexdigest())

if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('folder',type=Path,nargs='?',default=HERE/'third_party/emp')
    cli.add_argument('--series',action='store_true')
    args=cli.parse_args()
    build(args.folder,args.series)
