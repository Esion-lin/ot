"""Build the optional, offline C++17 research kernels against OpenSSL 3."""
import argparse
from pathlib import Path
import os, subprocess, sys

if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('--prefix', type=Path, help='OpenSSL installation with lib and include directories')
    cli.add_argument('--output', type=Path, default=Path('build/unified/ot_kernels.so'))
    opt = cli.parse_args()
    target = opt.output.resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    flags = [os.environ.get('CXX','c++'), '-O3','-std=c++17','-fPIC','-pthread','-Wall','-Wextra',
             '-dynamiclib' if sys.platform=='darwin' else '-shared']
    if opt.prefix:
        prefix = opt.prefix.resolve()
        flags += ['-I'+str(prefix/'include'), '-L'+str(prefix/'lib'), '-Wl,-rpath,'+str(prefix/'lib')]
    subprocess.run(flags+[str(Path(__file__).with_name('paper_kernels.cpp')), '-lcrypto', '-o', str(target)],check=True)
    print(target)
