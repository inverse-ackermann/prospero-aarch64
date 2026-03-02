An experiment in solving the [Prospero challenge](https://www.mattkeeter.com/projects/prospero/) with JIT compilation to aarch64 assembly generated with [dynasm-rs](https://github.com/CensoredUsername/dynasm-rs).

Currently it generates a 1024 by 1024 image in ~3 seconds on my M3 Pro, which is comparable to other straightforward JIT solutions, while code generation takes around ~10ms.

![behchmarks ran with [hyperfine](https://github.com/sharkdp/hyperfine/tree/master)](./etc/bench.png)

TODOs:

- generate vector code instead of scalar (easy change)
- try other regalloc algorithms
- add peephole optimizations, at least for redundant stores/loads
