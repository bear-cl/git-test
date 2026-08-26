#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import sys
import time
import ipaddress
import paramiko
import re

# ---------- 安全域判断 ----------
def get_zone(addr_str: str) -> str:
    ip_part = addr_str.split('/')[0]
    ip = ipaddress.ip_address(ip_part)
    if (ip in ipaddress.ip_network('10.11.20.0/24') or
        ip in ipaddress.ip_network('198.11.0.0/16')):
        return 'trust'
    else:
        return 'untrust'

# ---------- 自动补充掩码 ----------
def normalize_address(addr: str) -> str:
    if '/' not in addr:
        return addr + '/32'
    return addr

# ---------- 解析用户输入的服务信息 ----------
def parse_service_input(user_input: str):
    user_input = user_input.strip()
    if '/' in user_input:
        proto, port = user_input.split('/', 1)
        proto = proto.lower()
        if proto not in ('tcp', 'udp'):
            proto = 'tcp'
    else:
        proto = 'tcp'
        port = user_input
    if not port.isdigit():
        return None, None
    return proto, port

# ---------- 查询服务是否存在 ----------
def find_service(protocol: str, port: str, channel):
    cmd = f"show service | include {port}"
    channel.send(cmd + "\n")
    time.sleep(1)
    output = ""
    while channel.recv_ready():
        output += channel.recv(65535).decode('utf-8', errors='ignore')
        time.sleep(0.1)

    lines = output.splitlines()
    for line in lines:
        if not line.strip() or "show service" in line:
            continue
        parts = line.split()
        if len(parts) < 3:
            continue
        svc_name, svc_proto, svc_dst_port = parts[0], parts[1], parts[2]
        if ',' in svc_name or '-' in svc_name:
            continue
        if ',' in svc_dst_port or '-' in svc_dst_port:
            continue
        if svc_proto.upper() != protocol.upper():
            continue
        if svc_dst_port != port:
            continue
        return svc_name
    return None

# ---------- 主函数 ----------
def main():
    print("========== 山石防火墙策略创建（自动判断安全域+自动补掩码+智能服务处理）==========")

    name = input("请输入策略名称（变量a）：").strip()
    sip_raw = input("请输入源IP地址（变量b）：").strip()
    dip_raw = input("请输入目的IP地址（变量c）：").strip()
    service_input = input("请输入服务（如 8080 或 tcp/8080 或已有服务名）：").strip()
    desc = input("请输入描述信息（变量g，可为空）：").strip()

    # 校验单条
    for var, var_name in [(sip_raw, '源IP'), (dip_raw, '目的IP'), (service_input, '服务')]:
        if ',' in var or ' ' in var:
            print(f"错误：{var_name} 必须为单条，不能包含逗号或空格。")
            input("按任意键退出...")
            sys.exit(1)

    sip = normalize_address(sip_raw)
    dip = normalize_address(dip_raw)
    print(f"\n标准化后的地址：源 {sip}，目的 {dip}")

    from_zone = get_zone(sip_raw)
    to_zone = get_zone(dip_raw)
    print(f"自动识别：源区域 → {from_zone}，目的区域 → {to_zone}")

    # 解析服务输入
    proto, port = parse_service_input(service_input)
    if proto is None and port is None:
        service_name = service_input
        print(f"使用已有服务对象：{service_name}")
        service_commands = []
        auto_create = False
    else:
        auto_create = True
        service_name = None
        print(f"解析服务：协议={proto.upper()}，端口={port}")

    # SSH 连接
    host = "10.11.251.22"
    username = "hengyue"
    password = "HengYue@@25122ww"

    print(f"\n正在连接防火墙 {host} ...")
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    try:
        ssh.connect(host, username=username, password=password, timeout=10)
        channel = ssh.invoke_shell()
        time.sleep(1)
        if channel.recv_ready():
            channel.recv(65535)

        # ---------- 自动创建模式：查询服务 ----------
        if auto_create:
            found_name = find_service(proto, port, channel)
            if found_name:
                service_name = found_name
                print(f"发现已存在服务：{service_name}，将直接引用。")
                service_commands = []
            else:
                service_name = f"{proto}-{port}"
                print(f"未找到匹配服务，将创建新服务：{service_name}")
                service_commands = [
                    "configure",
                    f"service {service_name}",
                    f"{proto} dst-port {port}",
                    "exit"
                ]

        # ---------- 构建策略命令（已移除所有 save，并显式添加 policy-global） ----------
        policy_commands = [
            "configure",
            "policy-global",
            f"rule name {name} from {sip} to {dip} from-zone {from_zone} to-zone {to_zone} service {service_name} permit",
            f"rule name {name}"
        ]
        if desc:
            policy_commands.append(f"description {desc}")
        policy_commands.extend([
            "exit",                     # 退出规则子模式，回到 policy-global
            "policy-global",            # 显式确保在 policy-global 上下文（防止模式切换延迟）
            f"move name {name} after 15",
            "exit",                     # 退出 policy-global
            "exit"                      # 退出 configure
        ])

        # 组合最终命令
        if auto_create and service_commands:
            final_commands = service_commands + policy_commands[1:]
        else:
            final_commands = policy_commands

        # 预览并确认
        print("\n====== 即将在防火墙上执行的命令 ======")
        for idx, cmd in enumerate(final_commands, 1):
            print(f"{idx:2d}. {cmd}")
        print("======================================")

        confirm = input("\n是否继续执行？(y/N): ").strip().lower()
        if confirm != 'y':
            print("已取消执行。")
            input("按任意键退出...")
            sys.exit(0)

        # ---------- 逐条执行命令，实时检测错误 ----------
        print("\n开始执行命令...\n")
        output = ""
        error_occurred = False

        for idx, cmd in enumerate(final_commands):
            channel.send(cmd + "\n")
            time.sleep(1.0)
            if cmd.strip() == "exit" and idx < len(final_commands) - 1:
                time.sleep(1.5)

            while channel.recv_ready():
                output += channel.recv(65535).decode('utf-8', errors='ignore')
                time.sleep(0.1)

            lower_output = output.lower()
            if ("error" in lower_output or "fail" in lower_output) and "already exists" not in lower_output:
                error_occurred = True
                print(f"❌ 检测到错误，停止后续命令执行。")
                print(f"错误命令: {cmd}")
                print(f"错误输出片段:\n{output[-1000:]}")
                break

        if error_occurred:
            print("\n=== 执行中止，已输出错误信息 ===")
        else:
            time.sleep(1)
            while channel.recv_ready():
                output += channel.recv(65535).decode('utf-8', errors='ignore')
                time.sleep(0.1)

            print("\n=== 防火墙执行输出 ===")
            print(output if output else "(无输出)")

            if ("error" in output.lower() or "fail" in output.lower()) and "already exists" not in output.lower():
                print("\n⚠️ 可能存在执行错误，请检查上面的输出。")
            else:
                print("\n✅ 策略下发完成！")

    except Exception as e:
        print(f"\n❌ SSH 连接或执行失败：{e}")
    finally:
        ssh.close()

    input("\n按任意键退出...")

if __name__ == "__main__":
    main()