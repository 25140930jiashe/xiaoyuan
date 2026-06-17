from __future__ import annotations

import argparse
from datetime import datetime
from pathlib import Path

from tools import (
    derive_finding,
    ghidra_analysis,
    objdump_disassembly,
    objdump_rodata,
    r2_analysis,
    readelf_header,
    strings_scan,
    write_json,
)


class ReActAgent:
    def __init__(self, binary: Path, log_path: Path, vuln_path: Path) -> None:
        self.binary = binary
        self.log_path = log_path
        self.vuln_path = vuln_path
        self.logs: list[str] = []
        self.observations: dict[str, str] = {}

    def record(self, round_no: int, thought: str, action: str, observation: str) -> None:
        self.logs.append(
            "\n".join(
                [
                    f"第 {round_no} 轮",
                    f"思考: {thought}",
                    f"动作: {action}",
                    "观察:",
                    observation,
                    "",
                ]
            )
        )

    def run(self) -> dict[str, str]:
        if not self.binary.exists():
            raise FileNotFoundError(f"未找到目标二进制文件: {self.binary}")

        round_no = 1
        result = readelf_header(self.binary)
        self.observations["header"] = result.output
        self.record(
            round_no,
            "先识别二进制格式、架构和入口点，再做更深入的分析。",
            result.command,
            result.observation(),
        )

        round_no += 1
        result = strings_scan(self.binary)
        self.observations["strings"] = result.output
        self.record(
            round_no,
            "收集可打印字符串，用于推断程序用途和面向用户的状态提示。",
            result.command,
            result.observation(),
        )

        round_no += 1
        result = r2_analysis(self.binary)
        self.observations["r2"] = result.output
        self.record(
            round_no,
            "先用 r2 列出函数、字符串和 main 逻辑，作为第一份逆向分析视图。",
            result.command,
            result.observation(),
        )

        round_no += 1
        result = ghidra_analysis(self.binary)
        self.observations["ghidra"] = result.output
        self.record(
            round_no,
            "使用 Ghidra headless 作为第二份分析来源，并与 r2 视图交叉验证。",
            result.command,
            result.observation(),
        )

        round_no += 1
        result = objdump_disassembly(self.binary)
        self.observations["disassembly"] = result.output
        sink_focus = extract_focus(result.output)
        self.record(
            round_no,
            "检查输入处理和危险拷贝点附近的反汇编代码。",
            result.command,
            sink_focus,
        )

        round_no += 1
        result = objdump_rodata(self.binary)
        self.observations["rodata"] = result.output
        self.record(
            round_no,
            "把字符串地址映射到反汇编中，便于根据行为命名被分析的例程。",
            result.command,
            result.observation(),
        )

        round_no += 1
        finding = derive_finding(
            self.observations.get("disassembly", ""),
            self.observations.get("header", ""),
            self.observations.get("strings", ""),
        )
        final_observation = "\n".join(
            [
                f"vuln_type={finding['vuln_type']}",
                f"location={finding['location']}",
                f"cause={finding['cause']}",
                f"evidence={finding['evidence']}",
            ]
        )
        self.record(
            round_no,
            "只根据已观察到的静态证据生成结构化最终结果。",
            f"write_json {self.vuln_path}",
            final_observation,
        )

        self.flush(finding)
        return finding

    def flush(self, finding: dict[str, str]) -> None:
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        header = [
            "二进制 ReAct Agent 静态挖掘日志",
            f"时间: {datetime.now().isoformat(timespec='seconds')}",
            f"二进制文件: {self.binary}",
            "",
        ]
        self.log_path.write_text("\n".join(header + self.logs), encoding="utf-8")
        write_json(self.vuln_path, finding)


def extract_focus(disassembly: str) -> str:
    lines = disassembly.splitlines()
    interesting = []
    needles = [
        "<main>",
        "<check_password>",
        "<gadget_trap>",
        "scanf",
        "__isoc99_scanf",
        "strlen",
        "puts",
        "printf",
    ]
    for idx, line in enumerate(lines):
        if any(needle in line for needle in needles):
            start = max(0, idx - 3)
            end = min(len(lines), idx + 4)
            interesting.extend(lines[start:end])
            interesting.append("...")

    text = "\n".join(dict.fromkeys(interesting))
    if not text:
        text = disassembly[:3500]
    if len(text) > 5000:
        text = text[:5000] + "\n...[已截断]..."
    return text


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="ReAct 风格的二进制静态挖掘 Agent")
    parser.add_argument("--binary", default=default_binary(), help="目标二进制文件路径")
    parser.add_argument("--log", default="logs/run.txt", help="完整 ReAct 日志路径")
    parser.add_argument("--out", default="vuln.json", help="结构化 JSON 结果路径")
    return parser.parse_args()


def default_binary() -> str:
    for candidate in ["build/crackme.exe", "build/crackme", "challenge/challenge"]:
        if Path(candidate).exists():
            return candidate
    return "build/crackme"


def main() -> None:
    args = parse_args()
    agent = ReActAgent(Path(args.binary), Path(args.log), Path(args.out))
    finding = agent.run()
    print(f"已写入日志: {args.log}")
    print(f"已写入结果: {args.out}")
    print(f"最终结果: {finding['vuln_type']}，位置: {finding['location']}")


if __name__ == "__main__":
    main()
