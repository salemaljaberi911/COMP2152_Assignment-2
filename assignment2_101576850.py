"""
Author: Salem Aljaberi
Assignment: #2
Description: Port Scanner — A tool that scans a target machine for open network ports
"""

# TODO: Import the required modules (Step ii)
# socket, threading, sqlite3, os, platform, datetime
import socket
import threading
import sqlite3
import os
import platform
import datetime


# TODO: Print Python version and OS name (Step iii)
print("Python version :", platform.python_version())
print("The oprating System ", os.name)


# this will stores the nummbers and there service
common_part = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    3389: "RDP",
    8080: "HTTP-Alt"
}


# TODO: Create the NetworkTool parent class (Step v)
# - Constructor: takes target, stores as private self.__target
# - @property getter for target
# - @target.setter with empty string validation
# - Destructor: prints "NetworkTool instance destroyed"
class NetworkTool:
    def __init__(self, target):
        self.__target = target

    # Q3: What is the benefit of using @property and @target.setter?
    # @property and @target.setter allows controlled to acesses to private attribute
    # it will validate the vlues before changing it instead of letting any invalide value be put diractly
    # it will improved the source code and keep it safety and data protected
    @property
    def target(self):
        return self.__target

    @target.setter
    def target(self, value):
        if value != "":
            self.__target = value
        else:
            print("Error = Target cannot be empty")

    def __del__(self):
        print("NetworkTool instance destoroyed")


# Q1: How does PortScanner reuse code from NetworkTool?
# PortScanner ruese code from NetworkToll by inhert from it
# it use super().__init__(target) to store the targets in parant class
# it use target proptey and setter from NetworkTool.

# - Constructor: call super().__init__(target), initialize self.scan_results = [], self.lock = threading.Lock()
# - Destructor: print "PortScanner instance destroyed", call super().__del__()
class PortScanner(NetworkTool):
    def __init__(self, target):
        super().__init__(target)
        self.scan_results = []
        self.lock = threading.Lock()

    def __del__(self):
        print("PortScanner instanse destoryed")
        super().__del__()

    # - scan_port(self, port):
    #     Q4: What would happen without try-except here?
    #     Without try-execpt , the program may stop if a scoket error happens
    #     if the machine cannot be reached , scanne could be crash
    #     Using try-expcept helps the program countinue scanning others ports
    def scan_port(self, port):
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)

            # we use self.target because target is private in parent class
            result = sock.connect_ex((self.target, port))

            if result == 0:
                status = "Open"
            else:
                status = "Closed"

            service_name = common_part.get(port, "Unknown")

            self.lock.acquire()
            self.scan_results.append((port, status, service_name))
            self.lock.release()

        except socket.error as e:
            print(f"Error scanning port {port} - {e}")

        finally:
            if sock:
                sock.close()

    #
    #     - try-except with socket operations
    #     - Create socket, set timeout, connect_ex
    #     - Determine Open/Closed status
    #     - Look up service name from common_ports (use "Unknown" if not found)
    #     - Acquire lock, append (port, status, service_name) tuple, release lock
    #     - Close socket in finally block
    #     - Catch socket.error, print error message
    #
    # - get_open_ports(self):
    #     - Use list comprehension to return only "Open" results
    def get_open_ports(self):
        return [result for result in self.scan_results if result[1] == "Open"]

    #
    #     Q2: Why do we use threading instead of scanning one port at a time?
    #     We use threading to scan many ports at same time
    #     This makes the scanner faster then chiking each ports one by one
    #     if we do it outhout threding the scan will take long time

    # - scan_range(self, start_port, end_port):
    #     - Create threads list
    #     - Create Thread for each port targeting scan_port
    #     - Start all threads (one loop)
    #     - Join all threads (separate loop)
    def scan_range(self, start_port, end_port):
        threads = []

        for port in range(start_port, end_port + 1):
            thread = threading.Thread(target=self.scan_port, args=(port,))
            threads.append(thread)

        for thread in threads:
            thread.start()

        for thread in threads:
            thread.join()


# TODO: Create save_results(target, results) function (Step vii)
# - Connect to scan_history.db
# - CREATE TABLE IF NOT EXISTS scans (id, target, port, status, service, scan_date)
# - INSERT each result with datetime.datetime.now()
# - Commit, close
# - Wrap in try-except for sqlite3.Error
def save_results(target, results):
    try:
        conn = sqlite3.connect("scan_history.db")
        cursor = conn.cursor()

        cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT,
            port INTEGER,
            status TEXT,
            service TEXT,
            scan_date TEXT
        )
        """)

        for result in results:
            cursor.execute("""
            INSERT INTO scans (target, port, status, service, scan_date)
            VALUES (?, ?, ?, ?, ?)
            """, (target, result[0], result[1], result[2], str(datetime.datetime.now())))

        conn.commit()
        conn.close()

    except sqlite3.Error as e:
        print(f"Database error: {e}")


# TODO: Create load_past_scans() function (Step viii)
# - Connect to scan_history.db
# - SELECT all from scans
# - Print each row in readable format
# - Handle missing table/db: print "No past scans found."
# - Close connection
def load_past_scans():
    try:
        conn = sqlite3.connect("scan_history.db")
        cursor = conn.cursor()

        cursor.execute("SELECT * FROM scans")
        rows = cursor.fetchall()

        for row in rows:
            print(f"[{row[5]}] {row[1]} : Port {row[2]} ({row[4]}) - {row[3]}")

        conn.close()

    except sqlite3.Error:
        print("No past scans found.")


# ============================================================
# MAIN PROGRAM
# ============================================================
if __name__ == "__main__":
    target = input("Enter target IP (press Enter for 127.0.0.1): ").strip()
    if target == "":
        target = "127.0.0.1"

    try:
        start_port = int(input("Enter start port (1-1024): "))
        end_port = int(input("Enter end port (1-1024): "))

        if start_port < 1 or start_port > 1024 or end_port < 1 or end_port > 1024:
            print("Port must be between 1 and 1024.")
        elif end_port < start_port:
            print("End port must be greater than or equal to start port.")
        else:
            scanner = PortScanner(target)
            print(f"Scanning {target} from port {start_port} to {end_port}...")
            scanner.scan_range(start_port, end_port)

            open_ports = scanner.get_open_ports()

            print(f"--- Scan Results for {target} ---")
            for port, status, service in open_ports:
                print(f"Port {port}: {status} ({service})")
            print("------")
            print(f"Total open ports found: {len(open_ports)}")

            save_results(target, scanner.scan_results)

            choice = input("Would you like to see past scan history? (yes/no): ").strip().lower()
            if choice == "yes":
                load_past_scans()

    except ValueError:
        print("Invalid input. Please enter a valid integer.")

   

# Q5: New Feature Proposal
# I would add a feature that saves only open ports in a separate report file.
# This would make it easier for the user to read important scan results quickly.
# It can also help compare open ports from previous scans.
# Diagram: See diagram_studentID.png in the repository root