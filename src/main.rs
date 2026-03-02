use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use clap::Parser;

use dynasmrt::{AssemblyOffset, DynasmApi, ExecutableBuffer, dynasm};

use tinyvec::{ArrayVec, TinyVec, array_vec};

#[derive(Clone, Copy, Debug)]
enum Op {
    X,
    Y,
    Const(f32),
    Add(usize, usize),
    Sub(usize, usize),
    Mul(usize, usize),
    Max(usize, usize),
    Min(usize, usize),
    Neg(usize),
    Sqrt(usize),
}

impl Op {
    fn operand_vals(&self) -> ArrayVec<[usize; 2]> {
        match *self {
            Op::X => array_vec!(),
            Op::Y => array_vec!(),
            Op::Const(_) => array_vec!(),
            Op::Add(lhs, rhs) => array_vec!(lhs, rhs),
            Op::Sub(lhs, rhs) => array_vec!(lhs, rhs),
            Op::Mul(lhs, rhs) => array_vec!(lhs, rhs),
            Op::Max(lhs, rhs) => array_vec!(lhs, rhs),
            Op::Min(lhs, rhs) => array_vec!(lhs, rhs),
            Op::Neg(operand) => array_vec!([usize; 2] => operand),
            Op::Sqrt(operand) => array_vec!([usize; 2] => operand),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Insn {
    dst: usize,
    op: Op,
}

#[derive(Clone, Debug)]
struct Prog {
    insns: Vec<Insn>,
}

type SSAVal = usize;
type Pos = usize;
type Reg = usize;

impl Prog {
    fn from_file<T: AsRef<Path>>(path: T) -> std::io::Result<Self> {
        let file = BufReader::new(File::open(path.as_ref())?);

        let counter = &mut 0usize;
        let ssa_vals = &mut HashMap::<String, SSAVal>::new();

        fn name2idx(
            ssa_vals: &mut HashMap<String, SSAVal>,
            counter: &mut usize,
            name: &str,
        ) -> usize {
            *ssa_vals.entry(name.to_owned()).or_insert_with(|| {
                let val = *counter;
                *counter += 1;
                val
            })
        }

        let mut insns = Vec::new();

        for line in file.lines() {
            let Ok(line) = line else {
                continue;
            };
            if line.starts_with("#") {
                continue;
            }
            let splt: TinyVec<[_; 3]> = line.split_ascii_whitespace().collect();

            use Op::*;
            let op = match splt[1] {
                "var-x" => X,
                "var-y" => Y,
                "const" => Const(splt[2].parse().unwrap()),
                "add" => Add(
                    name2idx(ssa_vals, counter, splt[2]),
                    name2idx(ssa_vals, counter, splt[3]),
                ),
                "sub" => Sub(
                    name2idx(ssa_vals, counter, splt[2]),
                    name2idx(ssa_vals, counter, splt[3]),
                ),
                "mul" => Mul(
                    name2idx(ssa_vals, counter, splt[2]),
                    name2idx(ssa_vals, counter, splt[3]),
                ),
                "max" => Max(
                    name2idx(ssa_vals, counter, splt[2]),
                    name2idx(ssa_vals, counter, splt[3]),
                ),
                "min" => Min(
                    name2idx(ssa_vals, counter, splt[2]),
                    name2idx(ssa_vals, counter, splt[3]),
                ),
                "neg" => Neg(name2idx(ssa_vals, counter, splt[2])),
                "square" => Mul(
                    name2idx(ssa_vals, counter, splt[2]),
                    name2idx(ssa_vals, counter, splt[2]),
                ),
                "sqrt" => Sqrt(name2idx(ssa_vals, counter, splt[2])),
                _ => continue,
            };

            let dst = name2idx(ssa_vals, counter, splt[0]);
            let insn = Insn { dst, op };
            insns.push(insn);
        }

        Ok(Self { insns })
    }

    // here we reserve s0 and s1 for x and y respectively,
    // and s2 and s3 for data movement in case of spilling,
    // so valid regalloc targets are s4 - s31
    fn regalloc(&self) -> HashMap<SSAVal, Reg> {
        // TODO: this is possible to do in a single pass in reverse
        let mut interval_starts = HashMap::<SSAVal, Pos>::new();
        let mut interval_ends = HashMap::<SSAVal, Pos>::new();
        for (idx, insn) in self.insns.iter().enumerate() {
            interval_starts.insert(insn.dst, idx);
            for operand in insn.op.operand_vals().iter() {
                interval_ends.insert(*operand, idx);
            }
        }

        let mut dead_at = HashMap::<Pos, Vec<SSAVal>>::new();
        for insn in self.insns.iter() {
            dead_at
                .entry(*interval_ends.get(&insn.dst).unwrap_or(&self.insns.len()))
                .or_default()
                .push(insn.dst);
        }

        // 1000 registers and stack slots ought to be enough?
        // TODO: expand it dynamically
        let mut free_regs: BinaryHeap<Reverse<Reg>> = (0..1000).map(Reverse).collect();
        let mut val2reg = HashMap::new();

        for (idx, insn) in self.insns.iter().enumerate() {
            if let Some(vals) = dead_at.get(&idx) {
                for val in vals {
                    free_regs.push(Reverse(*val2reg.get(val).unwrap()));
                }
            }

            let reg = free_regs.pop().unwrap().0;
            val2reg.insert(insn.dst, reg);
        }

        val2reg
    }

    fn compile(&self) -> CompiledProg {
        // can't do anything about them in macro generated code
        #![allow(clippy::useless_conversion)]

        const NUM_PHYS_REG: Reg = 28; // 31 - 4 + 1
        const ALLOC_REG_OFFSET: u8 = 4;
        const SPILL_REGS: [u8; 2] = [2, 3];

        // TODO: change this API, currently any SSA value
        // can only be assigned to a single location through
        // its entire lifetime, which is suboptimal.
        // also needing scratch registers is unfortunate
        let regs = self.regalloc();

        let mut buffer = dynasmrt::aarch64::Assembler::new().unwrap();
        let offset = buffer.offset();

        // save s8-s15
        dynasm!(buffer
            ; stp s8, s9, [sp, -16]!
            ; stp s10, s11, [sp, -16]!
            ; stp s12, s13, [sp, -16]!
            ; stp s14, s15, [sp, -16]!
            ; sub sp, sp, 16
        );

        // TODO: refactor some copy&paste :(
        for insn in self.insns.iter() {
            for (idx, src) in insn.op.operand_vals().iter().enumerate() {
                let reg = *regs.get(src).unwrap();
                if reg >= NUM_PHYS_REG {
                    let offset = (NUM_PHYS_REG as i32 - reg as i32) as u32;
                    let lo = offset & 0xFFFF;
                    let hi = (offset >> 16) & 0xFFFF;
                    dynasm!(buffer
                        ; movz w0, lo
                        ; movk w0, hi, lsl 16
                        ; ldr S(SPILL_REGS[idx]), [sp, w0, sxtw #2]
                    )
                }
            }

            let dst_reg = *regs.get(&insn.dst).unwrap();
            let fixed_dst = if dst_reg >= NUM_PHYS_REG {
                2
            } else {
                dst_reg as u8 + ALLOC_REG_OFFSET
            };

            match insn.op {
                Op::X => {
                    dynasm!(buffer
                        ; fmov S(fixed_dst), s0
                    );
                }
                Op::Y => {
                    dynasm!(buffer
                        ; fmov S(fixed_dst), s1
                    );
                }
                Op::Const(val) => {
                    let lo = val.to_bits() & 0xFFFF;
                    let hi = (val.to_bits() >> 16) & 0xFFFF;
                    dynasm!(buffer
                        ; movz w0, lo
                        ; movk w0, hi, lsl 16
                        ; fmov S(fixed_dst), w0
                    );
                }
                Op::Add(lhs, rhs) => {
                    let lhs_reg = *regs.get(&lhs).unwrap();
                    let fixed_lhs = if lhs_reg >= NUM_PHYS_REG {
                        2
                    } else {
                        lhs_reg as u8 + ALLOC_REG_OFFSET
                    };
                    let rhs_reg = *regs.get(&rhs).unwrap();
                    let fixed_rhs = if rhs_reg >= NUM_PHYS_REG {
                        3
                    } else {
                        rhs_reg as u8 + ALLOC_REG_OFFSET
                    };
                    dynasm!(buffer
                        ; fadd S(fixed_dst), S(fixed_lhs), S(fixed_rhs)
                    );
                }
                Op::Sub(lhs, rhs) => {
                    let lhs_reg = *regs.get(&lhs).unwrap();
                    let fixed_lhs = if lhs_reg >= NUM_PHYS_REG {
                        2
                    } else {
                        lhs_reg as u8 + ALLOC_REG_OFFSET
                    };
                    let rhs_reg = *regs.get(&rhs).unwrap();
                    let fixed_rhs = if rhs_reg >= NUM_PHYS_REG {
                        3
                    } else {
                        rhs_reg as u8 + ALLOC_REG_OFFSET
                    };
                    dynasm!(buffer
                        ; fsub S(fixed_dst), S(fixed_lhs), S(fixed_rhs)
                    );
                }
                Op::Mul(lhs, rhs) => {
                    let lhs_reg = *regs.get(&lhs).unwrap();
                    let fixed_lhs = if lhs_reg >= NUM_PHYS_REG {
                        2
                    } else {
                        lhs_reg as u8 + ALLOC_REG_OFFSET
                    };
                    let rhs_reg = *regs.get(&rhs).unwrap();
                    let fixed_rhs = if rhs_reg >= NUM_PHYS_REG {
                        3
                    } else {
                        rhs_reg as u8 + ALLOC_REG_OFFSET
                    };
                    dynasm!(buffer
                        ; fmul S(fixed_dst), S(fixed_lhs), S(fixed_rhs)
                    );
                }
                Op::Max(lhs, rhs) => {
                    let lhs_reg = *regs.get(&lhs).unwrap();
                    let fixed_lhs = if lhs_reg >= NUM_PHYS_REG {
                        2
                    } else {
                        lhs_reg as u8 + ALLOC_REG_OFFSET
                    };
                    let rhs_reg = *regs.get(&rhs).unwrap();
                    let fixed_rhs = if rhs_reg >= NUM_PHYS_REG {
                        3
                    } else {
                        rhs_reg as u8 + ALLOC_REG_OFFSET
                    };
                    dynasm!(buffer
                        ; fmax S(fixed_dst), S(fixed_lhs), S(fixed_rhs)
                    );
                }
                Op::Min(lhs, rhs) => {
                    let lhs_reg = *regs.get(&lhs).unwrap();
                    let fixed_lhs = if lhs_reg >= NUM_PHYS_REG {
                        2
                    } else {
                        lhs_reg as u8 + ALLOC_REG_OFFSET
                    };
                    let rhs_reg = *regs.get(&rhs).unwrap();
                    let fixed_rhs = if rhs_reg >= NUM_PHYS_REG {
                        3
                    } else {
                        rhs_reg as u8 + ALLOC_REG_OFFSET
                    };
                    dynasm!(buffer
                        ; fmin S(fixed_dst), S(fixed_lhs), S(fixed_rhs)
                    );
                }
                Op::Neg(src) => {
                    let src_reg = *regs.get(&src).unwrap();
                    let fixed_src = if src_reg >= NUM_PHYS_REG {
                        2
                    } else {
                        src_reg as u8 + ALLOC_REG_OFFSET
                    };
                    dynasm!(buffer
                        ; fneg S(fixed_dst), S(fixed_src)
                    );
                }
                Op::Sqrt(src) => {
                    let src_reg = *regs.get(&src).unwrap();
                    let fixed_src = if src_reg >= NUM_PHYS_REG {
                        2
                    } else {
                        src_reg as u8 + ALLOC_REG_OFFSET
                    };
                    dynasm!(buffer
                        ; fsqrt S(fixed_dst), S(fixed_src)
                    );
                }
            }

            // move spilled data back to stack
            if dst_reg >= NUM_PHYS_REG {
                let offset = (NUM_PHYS_REG as i32 - dst_reg as i32) as u32;
                let lo = offset & 0xFFFF;
                let hi = (offset >> 16) & 0xFFFF;
                dynasm!(buffer
                    ; movz w0, lo
                    ; movk w0, hi, lsl 16
                    ; str s2, [sp, w0, sxtw #2]
                );
            }
        }

        // move return value to s0
        let ret_dst = *regs.get(&self.insns.last().unwrap().dst).unwrap();
        if ret_dst >= NUM_PHYS_REG {
            let offset = (NUM_PHYS_REG as i32 - ret_dst as i32) as u32;
            let lo = offset & 0xFFFF;
            let hi = (offset >> 16) & 0xFFFF;
            dynasm!(buffer
                ; movz w0, lo
                ; movk w0, hi, lsl 16
                ; ldr s0, [sp, w0, sxtw #2]
            )
        } else {
            dynasm!(buffer
                ; fmov s0, S(ret_dst as u8 + ALLOC_REG_OFFSET)
            );
        }

        // load callee-saved registers back, restore the stack
        dynasm!(buffer
            ; ldp s14, s15, [sp, 16]!
            ; ldp s12, s13, [sp, 16]!
            ; ldp s10, s11, [sp, 16]!
            ; ldp s8, s9, [sp, 16]!
            ; add sp, sp, 16
        );

        dynasm!(buffer
            ; ret
        );

        CompiledProg {
            offset,
            code: buffer.finalize().unwrap(),
        }
    }
}

struct CompiledProg {
    offset: AssemblyOffset,
    code: ExecutableBuffer,
}

impl CompiledProg {
    fn run(&self, x: f32, y: f32) -> f32 {
        let func: fn(f32, f32) -> f32 = unsafe { std::mem::transmute(self.code.ptr(self.offset)) };
        func(x, y)
    }
}

#[derive(Parser)]
struct Options {
    program_path: PathBuf,

    #[arg(short, long)]
    output_path: Option<PathBuf>,

    #[arg(short = 'W')]
    output_width: usize,

    #[arg(short = 'H')]
    output_height: usize,

    #[arg(short, default_value_t = false)]
    profile: bool,
}

fn linspace(lhs: f32, rhs: f32, count: usize) -> impl Iterator<Item=f32> {
    let delta = (rhs - lhs) / (count as f32 - 1.);
    std::iter::successors(Some(lhs), move |&val| {
        if val <= rhs - delta {
            Some(val + delta)
        } else {
            None
        }
    })
}

fn main() -> std::io::Result<()> {
    let options = Options::parse();

    let compiled = if options.profile {
        let compile_start = std::time::Instant::now();
        let prog = Prog::from_file(&options.program_path)?;
        let compiled = prog.compile();
        let compile_end = std::time::Instant::now();
        println!(
            "compilation time: {:?}",
            compile_end.duration_since(compile_start)
        );
        compiled
    } else {
        let prog = Prog::from_file(&options.program_path)?;
        prog.compile()
    };

    let mut out_file = BufWriter::new(
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(options.output_path.unwrap_or("out.ppm".into()))?,
    );

    write!(
        out_file,
        "P5\n{} {}\n255\n",
        options.output_width, options.output_height
    )?;


    for y in linspace(-1., 1., options.output_height).map(|y| -y) {
        for x in linspace(-1., 1., options.output_width) {
            let res = compiled.run(x, y);
            out_file.write_all(&[(res < 0.) as u8 * 255])?;
        }
    }

    Ok(())
}
