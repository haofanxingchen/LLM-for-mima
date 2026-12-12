"""Registry of external solver / analysis backends.

SymAgent deliberately does not reimplement every solver.  This module detects
which external tools are available and records the intended adapter status.
"""

from __future__ import annotations

import importlib.util
import shutil
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..config import ROOT


@dataclass
class Backend:
    name: str
    category: str
    available: bool
    location: str
    adapter: str
    description: str
    repo_url: Optional[str] = None

    def as_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _module(name: str) -> bool:
    return importlib.util.find_spec(name) is not None


def _exe(*names: str) -> Optional[str]:
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    return None


def _path(rel: str) -> Optional[str]:
    p = ROOT / rel
    return str(p) if p.exists() else None


def list_backends() -> List[Backend]:
    out: List[Backend] = []

    # Built-in / installed solver stack.
    out.append(Backend(
        "pysat", "SAT/MaxSAT", _module("pysat"),
        "Python module pysat", "implemented",
        "PRESENT 差分特征搜索当前使用 PySAT + RC2。",
        "https://github.com/pysathq/pysat",
    ))
    out.append(Backend(
        "ortools", "MILP/CP", _module("ortools"),
        "Python module ortools", "implemented",
        "PRESENT 差分特征的 CP-SAT 后端已接入（`--engine cpsat`）；MILP 凸包待接。",
        "https://github.com/google/or-tools",
    ))
    out.append(Backend(
        "z3", "SMT", _module("z3"),
        "Python module z3", "implemented",
        "PRESENT 差分特征的 Z3 Optimize 后端已接入（`--engine smt`）；布尔选择器模型，可扩展到位向量。",
        "https://github.com/Z3Prover/z3",
    ))
    out.append(Backend(
        "minizinc", "CP", bool(_exe("minizinc")),
        _exe("minizinc") or "not found", "planned",
        "MiniZinc/Chuffed 模型后端候选。",
        "https://github.com/MiniZinc/MiniZincIDE",
    ))

    # External cryptanalysis projects (clone into external/ or install).
    out.append(Backend(
        "cryptosmt", "SAT/SMT", bool(_exe("cryptosmt") or _path("external/cryptosmt")),
        _exe("cryptosmt") or _path("external/cryptosmt") or "not found", "candidate",
        "SAT/SMT 差分/线性/原像搜索；建议作为外部进程调用。",
        "https://github.com/kste/cryptosmt",
    ))
    out.append(Backend(
        "claasp", "MILP/SAT/SMT/CP", _module("claasp") or bool(_path("external/claasp")),
        _module("claasp") or _path("external/claasp") or "not found", "candidate",
        "从 DAG 描述自动生成模型；依赖 SageMath，建议独立环境。",
        "https://github.com/Crypto-TII/claasp",
    ))
    out.append(Backend(
        "zeroplus", "CP/SAT", bool(_path("external/zeroplus") or _path("external/zeroPlusPlus")),
        _path("external/zeroplus") or _path("external/zeroPlusPlus") or "not found", "candidate",
        "积分/不可能差分/零相关 + partial-sum 密钥恢复。",
        "https://github.com/hadipourh/zeroplus",
    ))
    out.append(Backend(
        "grain-of-salt", "SAT", bool(_path("external/grain-of-salt")),
        _path("external/grain-of-salt") or "not found", "candidate",
        "流密码 SAT 建模（Grain/Trivium）。",
        "https://github.com/msoos/grain-of-salt",
    ))
    out.append(Backend(
        "yaarx", "ARX", bool(_path("external/yaarx")),
        _path("external/yaarx") or "not found", "candidate",
        "ARX 模加差分分析工具箱。",
        "https://github.com/vesselinv/yaarx",
    ))

    # OR / search / exploration.
    out.append(Backend(
        "datasette", "SQL exploration", _module("datasette") or bool(_exe("datasette")),
        _exe("datasette") or ("Python module datasette" if _module("datasette") else "not found"),
        "implemented",
        "只读 SQLite Web UI/API/facets；`symagent datasette` 启动。",
        "https://github.com/simonw/datasette",
    ))
    out.append(Backend(
        "gurobi", "MILP", bool(_exe("gurobi_cl") or _module("gurobipy")),
        _exe("gurobi_cl") or ("Python module gurobipy" if _module("gurobipy") else "not found"),
        "candidate",
        "商业 MILP 求解器；可选，非必需。",
        "https://www.gurobi.com/",
    ))
    out.append(Backend(
        "scip", "MILP", bool(_exe("scip")),
        _exe("scip") or "not found", "candidate",
        "开源 MILP 求解器；OR-Tools/SCIP 均可做凸包模型。",
        "https://www.scipopt.org/",
    ))
    pycryptosat = _module("pycryptosat")
    out.append(Backend(
        "cryptominisat", "SAT",
        bool(_exe("cryptominisat5", "cryptominisat") or pycryptosat),
        _exe("cryptominisat5", "cryptominisat")
        or ("Python module pycryptosat" if pycryptosat else "not found"),
        "implemented" if pycryptosat else "candidate",
        "CryptoSMT 常用 SAT 后端；已检测 Python pycryptosat 绑定。" if pycryptosat
        else "CryptoSMT 常用 SAT 后端。",
        "https://github.com/msoos/cryptominisat",
    ))
    out.append(Backend(
        "kissat", "SAT", bool(_exe("kissat")),
        _exe("kissat") or "not found", "candidate",
        "现代 SAT 求解器。",
        "https://github.com/arminbiere/kissat",
    ))
    out.append(Backend(
        "cadical", "SAT", bool(_exe("cadical")),
        _exe("cadical") or "not found", "candidate",
        "现代 SAT 求解器。",
        "https://github.com/arminbiere/cadical",
    ))
    out.append(Backend(
        "sage", "math/SageMath", bool(_exe("sage")),
        _exe("sage") or "not found", "candidate",
        "CLAASP 依赖；也用于 GF(2) 线性代数/多项式计算。",
        "https://www.sagemath.org/",
    ))
    out.append(Backend(
        "python", "runtime", True, sys.executable, "implemented",
        "平台自身运行环境。",
    ))
    return out


def backend_summary() -> Dict[str, Any]:
    items = list_backends()
    return {
        "total": len(items),
        "available": sum(1 for b in items if b.available),
        "implemented": sum(1 for b in items if b.adapter == "implemented"),
        "items": [b.as_dict() for b in items],
    }
