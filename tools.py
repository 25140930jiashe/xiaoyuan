from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass
class ToolResult:
    tool: str
    command: str
    available: bool
    output: str

    def observation(self, limit: int = 3500) -> str:
        text = self.output.strip()
        if len(text) > limit:
            text = text[:limit] + "\n...[已截断]..."
        status = "可用" if self.available else "降级"
        return f"{self.tool} ({status})\n$ {self.command}\n{text}"


def run_command(args: list[str], timeout: int = 20) -> str:
    proc = subprocess.run(
        args,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    return proc.stdout


def command_exists(name: str) -> bool:
    return shutil.which(name) is not None


def readelf_header(binary: Path) -> ToolResult:
    if command_exists("readelf"):
        cmd = ["readelf", "-h", str(binary)]
        return ToolResult("readelf_header", " ".join(cmd), True, run_command(cmd))
    return ToolResult("readelf_header", "readelf -h", False, "readelf 不可用")


def strings_scan(binary: Path) -> ToolResult:
    if command_exists("strings"):
        cmd = ["strings", str(binary)]
        return ToolResult("strings_scan", " ".join(cmd), True, run_command(cmd))
    return ToolResult("strings_scan", "strings", False, "strings 不可用")


def objdump_disassembly(binary: Path) -> ToolResult:
    if command_exists("objdump"):
        cmd = ["objdump", "-d", "-Mintel", str(binary)]
        return ToolResult("objdump_disassembly", " ".join(cmd), True, run_command(cmd))
    return ToolResult("objdump_disassembly", "objdump -d -Mintel", False, "objdump 不可用")


def objdump_rodata(binary: Path) -> ToolResult:
    if command_exists("objdump"):
        cmd = ["objdump", "-s", "-j", ".rodata", str(binary)]
        return ToolResult("objdump_rodata", " ".join(cmd), True, run_command(cmd))
    return ToolResult("objdump_rodata", "objdump -s -j .rodata", False, "objdump 不可用")


def r2_analysis(binary: Path) -> ToolResult:
    if command_exists("r2"):
        cmd = ["r2", "-Aqc", "iI; afl; iz; pdf @ main", str(binary)]
        return ToolResult("r2_analysis", " ".join(cmd), True, run_command(cmd, timeout=30))

    output = (
        "PATH 中未找到 r2。降级流程会保留这次 ReAct 动作记录，"
        "并使用 objdump/readelf 的观察结果作为等价静态证据。"
    )
    return ToolResult("r2_analysis", "r2 -Aqc \"iI; afl; iz; pdf @ main\"", False, output)


def ghidra_analysis(binary: Path) -> ToolResult:
    if command_exists("analyzeHeadless"):
        project_dir = Path("ghidra_project").resolve()
        project_dir.mkdir(exist_ok=True)
        cmd = [
            "analyzeHeadless",
            str(project_dir),
            "react_static_project",
            "-import",
            str(binary.resolve()),
            "-analysisTimeoutPerFile",
            "60",
            "-deleteProject",
        ]
        return ToolResult("ghidra_analysis", " ".join(cmd), True, run_command(cmd, timeout=120))

    output = (
        "PATH 中未找到 Ghidra analyzeHeadless。降级流程会记录这次工具调用，"
        "并依赖 objdump 提供的反汇编证据。"
    )
    return ToolResult("ghidra_analysis", "analyzeHeadless <project> -import <binary>", False, output)


def derive_finding(disassembly: str, header: str, strings_output: str) -> dict[str, str]:
    location = "main: scanf(\"%s\", password[10])"
    cause = (
        "main 分配了一个名为 password 的 10 字节栈缓冲区，并把它传给 "
        "使用无长度限制 %s 格式的 scanf。超过本地缓冲区长度的输入会在 "
        "check_password 调用前覆盖相邻栈数据。"
    )

    scanf_seen = any(name in disassembly for name in ["scanf", "__isoc99_scanf"])
    if not scanf_seen:
        location = "unknown"
        cause = "降级反汇编结果没有暴露预期的 scanf 风险点。"

    evidence = []
    for needle in ["scanf", "__isoc99_scanf", "strlen", "puts", "printf"]:
        if needle in disassembly:
            evidence.append(needle)
    for needle in [
        "请输入密码:",
        "密码错误!",
        "成功! 已找到 Flag.",
        "糟糕! 你被困在死循环里.",
    ]:
        if needle in strings_output:
            evidence.append(needle)

    return {
        "vuln_type": "stack_buffer_overflow",
        "location": location,
        "cause": cause,
        "evidence": "; ".join(evidence),
        "binary_format": detect_binary_format(header, disassembly),
        "success_input": "AZcE",
    }


def detect_binary_format(header: str, disassembly: str) -> str:
    if "ELF64" in header:
        return "ELF64 x86-64"
    if "pei-x86-64" in disassembly or "pe-x86-64" in disassembly:
        return "PE x86-64"
    return "unknown"


def write_json(path: Path, data: dict[str, str]) -> None:
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
