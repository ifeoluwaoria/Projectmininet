#!/usr/bin/env python3
"""
Experiment Runner: Compare System A (static) vs System B (adaptive)
Counts isolation events from Ryu logs.
"""

import subprocess
import time
import signal
import os
import sys

def run_controller(ctrl_file, duration=30):
    """Start Ryu with given controller, wait, then count ISOLATING events."""
    print(f"\n[+] Running {ctrl_file}...")
    log_file = f"{ctrl_file}.log"
    with open(log_file, 'w') as f:
        proc = subprocess.Popen(['ryu-manager', ctrl_file],
                                stdout=f, stderr=subprocess.STDOUT,
                                bufsize=0)   # unbuffered output
    time.sleep(3)  # allow controller to start
    print("[*] Controller started. Now run the attack manually in Mininet.")
    print("[*] In Mininet CLI, type: h1 python3 ~/zta_project/code/attack_lateral_advanced.py")
    print("[*] Press Enter after the attack is complete...")
    input()  # wait for user to press Enter
    proc.terminate()
    time.sleep(1)   # give time for process to flush logs
    proc.wait()
    # Count isolation events
    with open(log_file, 'r') as f:
        logs = f.read()
    isolations = logs.count("ISOLATING")
    print(f"   Isolation events: {isolations}")
    return isolations

def main():
    print("=== ZTA Experiment Runner ===")
    print("1. Run System A (static)")
    print("2. Run System B (adaptive)")
    print("3. Compare both (A then B)")
    choice = input("Select option: ")
    
    if choice == '1':
        run_controller('system_a_static.py')
    elif choice == '2':
        run_controller('system_b_adaptive.py')
    elif choice == '3':
        iso_a = run_controller('system_a_static.py')
        time.sleep(2)
        iso_b = run_controller('system_b_adaptive.py')
        print("\n=== Comparison Results ===")
        print(f"System A (Static): {iso_a} isolation events")
        print(f"System B (Adaptive): {iso_b} isolation events")
        if iso_b > iso_a:
            print("✅ System B detected and contained lateral movement.")
        else:
            print("❌ System B did not outperform System A.")
    else:
        print("Invalid choice.")

if __name__ == '__main__':
    main()
