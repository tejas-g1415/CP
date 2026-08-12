import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import subprocess
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import os
import platform
import mysql.connector
import numpy as np
# uvgbhvygbhnjvgbhjkvubhnjkvgubhjnvuhbnj
class HashApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("SimuLock - Hashing GUI")
        self.geometry("800x600")
        self.configure(bg="#f5f5f5")

        # Backend path
        self.backend_name = "backend.exe" if platform.system() == "Windows" else "backend"
        self.backend_path = os.path.join(os.path.dirname(__file__), self.backend_name)

        # MySQL connection
        try:
            self.db = mysql.connector.connect(
                host="localhost",
                user="root",
                password="Pass@123",  # Change if needed
                database="simulock_db"
            )
            self.cursor = self.db.cursor()
            self.cursor.execute("""
                CREATE TABLE IF NOT EXISTS hash_results (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    algorithm VARCHAR(50),
                    file_size INT,
                    hash_value VARCHAR(128),
                    time_taken FLOAT,
                    memory_used INT
                )
            """)
            self.db.commit()
        except mysql.connector.Error as err:
            messagebox.showerror("Database Error", f"Failed to connect to MySQL: {err}")
            self.destroy()
            return

        # Notebook
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        self.hashing_frame = tk.Frame(self.notebook, bg="#f5f5f5")
        self.benchmark_frame = tk.Frame(self.notebook, bg="#f5f5f5")
        self.verify_frame = tk.Frame(self.notebook, bg="#f5f5f5")
        self.notebook.add(self.hashing_frame, text="Hashing")
        self.notebook.add(self.benchmark_frame, text="Benchmark")
        self.notebook.add(self.verify_frame, text="Verify HMAC")

        self.setup_hashing_tab()
        self.setup_benchmark_tab()
        self.setup_verify_tab()

    def setup_hashing_tab(self):
        tk.Label(self.hashing_frame, text="SimuLock Hashing", font=("Arial", 16, "bold"), bg="#f5f5f5").pack(pady=10)

        input_frame = tk.Frame(self.hashing_frame, bg="#f5f5f5")
        input_frame.pack(pady=10)
        tk.Label(input_frame, text="Input:", bg="#f5f5f5").pack(anchor=tk.W)
        self.input_text = tk.Text(input_frame, height=5, width=50)
        self.input_text.pack(side=tk.LEFT, padx=5)
        self.input_file_var = tk.StringVar()
        tk.Entry(input_frame, textvariable=self.input_file_var, width=40).pack(side=tk.LEFT, padx=5)
        tk.Button(input_frame, text="Browse File", command=self.select_file, bg="#2196F3", fg="white").pack(side=tk.LEFT, padx=5)

        algo_frame = tk.Frame(self.hashing_frame, bg="#f5f5f5")
        algo_frame.pack(pady=5)
        tk.Label(algo_frame, text="Algorithm:", bg="#f5f5f5").pack(side=tk.LEFT, padx=5)
        self.algo_var = tk.StringVar()
        algo_box = ttk.Combobox(algo_frame, textvariable=self.algo_var, state="readonly")
        algo_box["values"] = ("SHA-256", "SHA-512", "BLAKE2b", "HMAC-SHA256", "HMAC-SHA512", "HMAC-BLAKE2b")
        algo_box.current(0)
        algo_box.pack(side=tk.LEFT, padx=5)

        self.key_var = tk.StringVar()
        tk.Label(self.hashing_frame, text="HMAC Key (required for HMAC algos):", bg="#f5f5f5").pack(pady=5)
        tk.Entry(self.hashing_frame, textvariable=self.key_var, width=40).pack(pady=5)

        tk.Button(self.hashing_frame, text="Hash", command=self.run_backend, bg="#4CAF50", fg="white", font=("Arial", 12, "bold")).pack(pady=10)

        self.output_text = tk.Text(self.hashing_frame, height=10, width=70)
        self.output_text.pack(pady=10)

    def setup_benchmark_tab(self):
        tk.Label(self.benchmark_frame, text="Benchmark - Hash Three Files", font=("Arial", 16, "bold"), bg="#f5f5f5").pack(pady=10)

        file_frame = tk.Frame(self.benchmark_frame, bg="#f5f5f5")
        file_frame.pack(pady=10)
        tk.Label(file_frame, text="Select Three Files (Small, Medium, Large):", bg="#f5f5f5").pack(anchor=tk.W)

        self.file_paths = []
        for i in range(3):
            path_var = tk.StringVar()
            entry = tk.Entry(file_frame, textvariable=path_var, width=40)
            entry.pack(pady=5)
            btn = tk.Button(file_frame, text=f"Browse File {i+1}", command=lambda v=path_var: self.select_file_bench(v), bg="#2196F3", fg="white")
            btn.pack(pady=5)
            self.file_paths.append(path_var)

        self.bench_key_var = tk.StringVar()
        tk.Label(self.benchmark_frame, text="HMAC Key (required for HMAC algos):", bg="#f5f5f5").pack(pady=5)
        tk.Entry(self.benchmark_frame, textvariable=self.bench_key_var, width=40).pack(pady=5)

        run_btn = tk.Button(self.benchmark_frame, text="Hash and Store", command=self.hash_and_store, bg="#4CAF50", fg="white", font=("Arial", 12, "bold"))
        run_btn.pack(pady=10)

        show_graph_btn = tk.Button(self.benchmark_frame, text="Show Graphs", command=self.show_graphs, bg="#2196F3", fg="white", font=("Arial", 12, "bold"))
        show_graph_btn.pack(pady=10)

        self.bench_output_text = tk.Text(self.benchmark_frame, height=10, width=70)
        self.bench_output_text.pack(pady=10)

    def setup_verify_tab(self):
        tk.Label(self.verify_frame, text="HMAC Verification", font=("Arial", 16, "bold"), bg="#f5f5f5").pack(pady=10)

        file_frame = tk.Frame(self.verify_frame, bg="#f5f5f5")
        file_frame.pack(pady=5)
        tk.Label(file_frame, text="Select File:", bg="#f5f5f5").pack(side=tk.LEFT)
        self.verify_file_var = tk.StringVar()
        tk.Entry(file_frame, textvariable=self.verify_file_var, width=40).pack(side=tk.LEFT, padx=5)
        tk.Button(file_frame, text="Browse", command=self.select_verify_file, bg="#2196F3", fg="white").pack(side=tk.LEFT, padx=5)

        algo_frame = tk.Frame(self.verify_frame, bg="#f5f5f5")
        algo_frame.pack(pady=5)
        tk.Label(algo_frame, text="HMAC Algorithm:", bg="#f5f5f5").pack(side=tk.LEFT, padx=5)
        self.verify_algo_var = tk.StringVar()
        algo_box = ttk.Combobox(algo_frame, textvariable=self.verify_algo_var, state="readonly")
        algo_box["values"] = ("HMAC-SHA256", "HMAC-SHA512", "HMAC-BLAKE2b")
        algo_box.current(2)  # Default to HMAC-BLAKE2b
        algo_box.pack(side=tk.LEFT, padx=5)

        tk.Label(self.verify_frame, text="HMAC Key:", bg="#f5f5f5").pack(pady=5)
        self.verify_key_var = tk.StringVar()
        tk.Entry(self.verify_frame, textvariable=self.verify_key_var, width=40).pack(pady=5)

        tk.Label(self.verify_frame, text="Enter HMAC Digest:", bg="#f5f5f5").pack(pady=5)
        self.verify_hmac_var = tk.StringVar()
        tk.Entry(self.verify_frame, textvariable=self.verify_hmac_var, width=40).pack(pady=5)

        self.tamper_var = tk.BooleanVar()
        tk.Checkbutton(self.verify_frame, text="Tamper File (append '!')", variable=self.tamper_var, bg="#f5f5f5").pack(pady=5)

        tk.Button(self.verify_frame, text="Verify", command=self.verify_hmac, bg="#4CAF50", fg="white").pack(pady=10)

        self.verify_output_text = tk.Text(self.verify_frame, height=5, width=70)
        self.verify_output_text.pack(pady=10)

    def select_file(self):
        filename = filedialog.askopenfilename()
        if filename:
            self.input_file_var.set(filename)
            self.input_text.delete(1.0, tk.END)

    def select_file_bench(self, path_var):
        filename = filedialog.askopenfilename()
        if filename:
            path_var.set(filename)

    def select_verify_file(self):
        filename = filedialog.askopenfilename()
        if filename:
            self.verify_file_var.set(filename)

    def run_backend(self):
        algo = self.algo_var.get()
        input_data = self.input_text.get(1.0, tk.END).strip()
        file_path = self.input_file_var.get().strip()
        key = self.key_var.get().strip() if "HMAC" in algo else None

        if not algo:
            messagebox.showwarning("Input Error", "Select an algorithm.")
            return
        if not input_data and not file_path:
            messagebox.showwarning("Input Error", "Enter text or select a file.")
            return
        if "HMAC" in algo and not key:
            messagebox.showwarning("Input Error", "HMAC requires a non-empty key.")
            return

        args = [self.backend_path, algo]
        if file_path:
            args.extend(["-f", file_path])
        else:
            args.append(input_data)
        if key:
            args.append(key)

        # Debug: Log command to file
        with open("debug.log", "a") as f:
            f.write(f"Running command: {args}\n")

        print("Debug: Running command:", args)
        print("Debug: Backend path exists:", os.path.exists(self.backend_path))
        print("Debug: File path exists:", os.path.exists(file_path) if file_path else "No file selected")
        try:
            result = subprocess.run(args, capture_output=True, text=True, timeout=60, shell=False)
            self.output_text.delete(1.0, tk.END)
            # Log stderr even on success for debugging
            with open("debug.log", "a") as f:
                f.write(f"stdout: {result.stdout}\nstderr: {result.stderr}\n")
            if result.returncode != 0:
                error_msg = result.stderr.strip() if result.stderr else "Unknown error occurred (empty stderr)"
                self.output_text.insert(tk.END, f"Error: {error_msg}\nReturn Code: {result.returncode}\nCommand: {args}")
                print("Debug: stderr:", result.stderr)
                print("Debug: stdout:", result.stdout)
                return
            self.output_text.insert(tk.END, result.stdout)
        except FileNotFoundError:
            self.output_text.delete(1.0, tk.END)
            self.output_text.insert(tk.END, f"Error: backend executable not found at {self.backend_path}")
        except subprocess.TimeoutExpired:
            self.output_text.delete(1.0, tk.END)
            self.output_text.insert(tk.END, "Error: Backend execution timed out after 60 seconds")
        except Exception as e:
            self.output_text.delete(1.0, tk.END)
            self.output_text.insert(tk.END, f"Execution Error: {str(e)}\nCommand: {args}")
            print("Debug: Exception:", str(e))

    def hash_and_store(self):
        file_paths = [var.get().strip() for var in self.file_paths if var.get().strip()]
        if len(file_paths) < 3:
            messagebox.showwarning("Input Error", "Select three files.")
            return

        key = self.bench_key_var.get().strip()
        if not key:
            messagebox.showwarning("Input Error", "HMAC requires a non-empty key.")
            return

        algorithms = ["SHA-256", "SHA-512", "BLAKE2b", "HMAC-SHA256", "HMAC-SHA512", "HMAC-BLAKE2b"]

        self.bench_output_text.delete(1.0, tk.END)
        self.bench_output_text.insert(tk.END, "Hashing and storing...\n")

        for path in file_paths:
            if not os.path.exists(path):
                self.bench_output_text.insert(tk.END, f"Error: File {path} not found\n")
                continue
            file_size = os.path.getsize(path)
            for algo in algorithms:
                args = [self.backend_path, algo, "-f", path]
                if "HMAC" in algo:
                    args.append(key)
                try:
                    result = subprocess.run(args, capture_output=True, text=True, timeout=60)
                    if result.returncode != 0:
                        self.bench_output_text.insert(tk.END, f"Error for {algo} on {path}: {result.stderr}\n")
                        continue

                    output = result.stdout
                    hash_line = [line for line in output.splitlines() if algo in line][0]
                    hash_value = hash_line.split(": ")[1].strip()
                    time_line = [line for line in output.splitlines() if "Time taken" in line][0]
                    time_taken = float(time_line.split(":")[1].split(" ")[1])
                    mem_line = [line for line in output.splitlines() if "Memory usage" in line][0]
                    memory_used = int(mem_line.split(":")[1].split(" ")[1])

                    sql = "INSERT INTO hash_results (algorithm, file_size, hash_value, time_taken, memory_used) VALUES (%s, %s, %s, %s, %s)"
                    val = (algo, file_size, hash_value, time_taken, memory_used)
                    self.cursor.execute(sql, val)
                    self.db.commit()

                    self.bench_output_text.insert(tk.END, f"{algo} on {os.path.basename(path)} (Size: {file_size} bytes): Hash={hash_value}, Time={time_taken}s, Memory={memory_used} bytes\n")

                except Exception as e:
                    self.bench_output_text.insert(tk.END, f"Error for {algo} on {path}: {str(e)}\n")

        self.bench_output_text.insert(tk.END, "Done! Click 'Show Graphs' to view.\n")

    def show_graphs(self):
        self.cursor.execute("SELECT algorithm, file_size, time_taken, memory_used FROM hash_results ORDER BY file_size")
        results = self.cursor.fetchall()

        if not results:
            messagebox.showwarning("No Data", "Hash and store data first.")
            return

        algorithms = ["SHA-256", "SHA-512", "BLAKE2b", "HMAC-SHA256", "HMAC-SHA512", "HMAC-BLAKE2b"]
        sizes = sorted(set([r[1] for r in results]))
        times = {algo: [] for algo in algorithms}
        memories = {algo: [] for algo in algorithms}

        # Debug: Log all data points
        with open("graph_debug.log", "a") as f:
            f.write(f"Results: {results}\n")

        # Populate data with explicit checks
        for size in sizes:
            for algo in algorithms:
                time = next((r[2] for r in results if r[0] == algo and r[1] == size), None)
                mem = next((r[3] for r in results if r[0] == algo and r[1] == size), None)
                times[algo].append(time if time is not None else 0)
                memories[algo].append(mem if mem is not None else 0)
                with open("graph_debug.log", "a") as f:
                    f.write(f"Algo: {algo}, Size: {size}, Time: {time}, Memory: {mem}\n")

        graph_window = tk.Toplevel(self)
        graph_window.title("Hashing Performance Graphs")
        graph_window.geometry("800x600")
        graph_window.configure(bg="#f5f5f5")

        fig, axs = plt.subplots(2, 1, figsize=(8, 10))
        colors = ['blue', 'green', 'red', 'purple', 'orange', 'cyan']
        for i, algo in enumerate(algorithms):
            if any(t is not None and t != 0 for t in times[algo]):  # Only plot if there’s valid data
                axs[0].plot(sizes, times[algo], marker='o', color=colors[i], label=algo)
        axs[0].set_title("Hash Time vs File Size")
        axs[0].set_xlabel("File Size (bytes)")
        axs[0].set_ylabel("Time (seconds)")
        axs[0].legend()
        axs[0].grid(True)

        for i, algo in enumerate(algorithms):
            if any(m is not None and m != 0 for m in memories[algo]):  # Only plot if there’s valid data
                axs[1].plot(sizes, memories[algo], marker='o', color=colors[i], label=algo)
        axs[1].set_title("Hash Memory vs File Size")
        axs[1].set_xlabel("File Size (bytes)")
        axs[1].set_ylabel("Memory (bytes)")
        axs[1].legend()
        axs[1].grid(True)

        fig.tight_layout()
        canvas = FigureCanvasTkAgg(fig, master=graph_window)
        canvas.draw()
        canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True)

    def verify_hmac(self):
        file_path = self.verify_file_var.get().strip()
        algo = self.verify_algo_var.get()
        key = self.verify_key_var.get().strip()
        input_hmac = self.verify_hmac_var.get().strip()
        tamper = self.tamper_var.get()

        if not file_path or not algo or not key or not input_hmac:
            messagebox.showwarning("Input Error", "Provide file, algorithm, key, and HMAC digest.")
            return

        if not os.path.exists(file_path):
            self.verify_output_text.delete(1.0, tk.END)
            self.verify_output_text.insert(tk.END, f"Error: File {file_path} not found\n")
            return

        # Read file, optionally tamper
        with open(file_path, "rb") as f:
            data = f.read()
        if tamper:
            data += b"!"

        # Write tampered data to a temporary file
        temp_file = "temp_tampered.txt"
        with open(temp_file, "wb") as f:
            f.write(data)

        args = [self.backend_path, algo, "-f", temp_file, key]
        print("Debug: Verify command:", args)
        try:
            result = subprocess.run(args, capture_output=True, text=True, timeout=60)
            self.verify_output_text.delete(1.0, tk.END)
            if result.returncode != 0:
                error_msg = result.stderr.strip() if result.stderr else "Unknown error occurred (empty stderr)"
                self.verify_output_text.insert(tk.END, f"Error: {error_msg}\nReturn Code: {result.returncode}")
                print("Debug: stderr:", result.stderr)
                print("Debug: stdout:", result.stdout)
                os.remove(temp_file)
                return
            computed_hmac = result.stdout.split(": ")[1].split("\n")[0]
            self.verify_output_text.delete(1.0, tk.END)
            if computed_hmac == input_hmac:
                self.verify_output_text.insert(tk.END, "HMAC Valid: File is authentic and untampered\n")
            else:
                self.verify_output_text.insert(tk.END, "HMAC Invalid: File tampered or wrong key\n")
        except Exception as e:
            self.verify_output_text.delete(1.0, tk.END)
            self.verify_output_text.insert(tk.END, f"Verification Error: {str(e)}")
            print("Debug: Exception:", str(e))
        finally:
            if os.path.exists(temp_file):
                os.remove(temp_file)

if __name__ == "__main__":
    app = HashApp()
    app.mainloop()
