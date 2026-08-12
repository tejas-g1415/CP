import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import subprocess
import matplotlib
matplotlib.use("TkAgg")
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import os, platform, sys, tempfile, shutil, re
import mysql.connector
import numpy as np

class HashApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.app_name = "HashEasy"
        self.title(f"{self.app_name} - Advanced Hashing Platform")
        self.geometry("1100x780"); self.minsize(980, 700)

        self.colors = {
            'primary':'#5B86E5','secondary':'#36D1DC','accent':'#00c2ff',
            'success':'#22c55e','warning':'#f59e0b','danger':'#ef4444',
            'bg_light':'#f4f6fb','card_light':'#ffffff','text_dark':'#1f2937','muted':'#6b7280',
            'bg_dark':'#0f172a','card_dark':'#0b1220','text_light':'#e5e7eb'
        }
        self.is_dark = tk.BooleanVar(value=False)
        self._apply_base_theme()

        self.backend_name = "backend.exe" if platform.system()=="Windows" else "backend"
        self.backend_path = self._resolve_backend_path(self.backend_name)

        try:
            self.db = mysql.connector.connect(host="localhost", user="root",
                                              password="Pass@123", database="simulock_db")
            self.cursor = self.db.cursor()
            self.cursor.execute("""
                CREATE TABLE IF NOT EXISTS hash_results(
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    algorithm VARCHAR(50),
                    file_size BIGINT,
                    hash_value VARCHAR(256),
                    time_taken DOUBLE,
                    memory_used BIGINT
                );
            """)
            self.db.commit()
        except mysql.connector.Error as err:
            messagebox.showerror("Database Error", f"Failed to connect to MySQL: {err}")
            self.destroy(); return

        self._build_header()
        self._build_main_content()
        self.protocol("WM_DELETE_WINDOW", self.on_close)

    # ---------- THEME ----------
    def _apply_base_theme(self):
        self.configure(bg= self.colors['bg_light'] if not self.is_dark.get() else self.colors['bg_dark'])
        style=ttk.Style(); style.theme_use('clam')
        style.configure('Gradient.TNotebook', background=self['bg'], borderwidth=0)
        style.configure('Gradient.TNotebook.Tab', padding=[18,10], font=('Segoe UI',12,'bold'),
                        background=self._card_bg(), foreground=self._fg(),
                        lightcolor=self._card_bg(), bordercolor=self._card_bg(), focuscolor=self._card_bg())
        style.map('Gradient.TNotebook.Tab',
                  background=[('selected', self._card_bg())],
                  foreground=[('selected', self._fg_primary())])
        style.configure('TCombobox', fieldbackground=self._card_bg(), background=self._card_bg(), foreground=self._fg())

    def _fg(self): return self.colors['text_dark'] if not self.is_dark.get() else self.colors['text_light']
    def _fg_muted(self): return self.colors['muted'] if not self.is_dark.get() else '#9aa3b2'
    def _fg_primary(self): return '#ffffff' if not self.is_dark.get() else '#eaf2ff'
    def _bg(self): return self.colors['bg_light'] if not self.is_dark.get() else self.colors['bg_dark']
    def _card_bg(self): return self.colors['card_light'] if not self.is_dark.get() else self.colors['card_dark']
    def _shadow(self): return '#e5e7eb' if not self.is_dark.get() else '#151c2b'

    def _build_header(self):
        self.header = tk.Canvas(self, height=110, highlightthickness=0, bd=0)
        self.header.pack(fill=tk.X); self.header.bind("<Configure>", self._draw_header_gradient)
        self.header_title = self.header.create_text(0, 0, text=f"🔐 {self.app_name}",
                                                    font=("Segoe UI", 28, "bold"), fill="#ffffff")
        self.header_subtitle = self.header.create_text(0, 0, text="Advanced Cryptographic Hashing Platform",
                                                       font=("Segoe UI", 12), fill="#e6f6ff")
        self.toggle_frame = tk.Frame(self, bg=self._bg())
        self.toggle_btn = tk.Checkbutton(self.toggle_frame, text="🌙 Dark Mode",
                                         variable=self.is_dark, command=self._toggle_theme,
                                         font=("Segoe UI", 10, "bold"),
                                         bg=self._bg(), fg=self._fg(),
                                         activebackground=self._bg(), activeforeground=self._fg(),
                                         selectcolor=self._card_bg(), relief=tk.FLAT, bd=0)
        self.toggle_btn.pack(ipadx=8, ipady=4); self.toggle_frame.place(relx=0.96, rely=0.08, anchor='ne')

    def _draw_header_gradient(self, event=None):
        self.header.delete("all"); w=self.header.winfo_width(); h=self.header.winfo_height()
        left=self.colors['secondary']; right=self.colors['primary']; steps=max(w,1)
        for i in range(steps):
            t=i/steps
            def h2r(c): c=c.lstrip('#'); return tuple(int(c[i:i+2],16) for i in (0,2,4))
            def r2h(r,g,b): return f'#{r:02x}{g:02x}{b:02x}'
            r1,g1,b1=h2r(left); r2,g2,b2=h2r(right)
            r=int(r1+(r2-r1)*t); g=int(g1+(g2-g1)*t); b=int(b1+(b2-b1)*t)
            self.header.create_line(i,0,i,h,fill=r2h(r,g,b))
        self.header.coords(self.header_title, w/2, h/2 - 8)
        self.header.coords(self.header_subtitle, w/2, h/2 + 18)

    def _toggle_theme(self):
        self._apply_base_theme()
        self.toggle_frame.configure(bg=self._bg()); self.toggle_btn.configure(bg=self._bg(), fg=self._fg(),
                                                                              activebackground=self._bg(),
                                                                              activeforeground=self._fg(),
                                                                              selectcolor=self._card_bg())
        self.main_area.configure(bg=self._bg())
        for ch in self.main_area.winfo_children():
            ch.configure(bg=self._bg()) if not isinstance(ch, ttk.Notebook) else ch.configure(style='Gradient.TNotebook')
        self._draw_header_gradient()

    # ---------- MAIN LAYOUT ----------
    def _build_main_content(self):
        self.main_area = tk.Frame(self, bg=self._bg()); self.main_area.pack(fill=tk.BOTH, expand=True, padx=18, pady=18)
        self.notebook = ttk.Notebook(self.main_area, style='Gradient.TNotebook'); self.notebook.pack(fill=tk.BOTH, expand=True)

        self.hashing_frame = tk.Frame(self.notebook, bg=self._bg())
        self.benchmark_frame = tk.Frame(self.notebook, bg=self._bg())
        self.verify_frame = tk.Frame(self.notebook, bg=self._bg())

        self.notebook.add(self.hashing_frame, text="  🔨 Hashing  ")
        self.notebook.add(self.benchmark_frame, text="  📊 Benchmark  ")
        self.notebook.add(self.verify_frame, text="  ✓ Verify HMAC  ")

        self._setup_hashing_tab()
        self._setup_benchmark_tab()
        self._setup_verify_tab()

    def _card(self, parent, title=None):
        w = tk.Frame(parent, bg=self._bg()); w.pack(fill=tk.BOTH, expand=True)
        tk.Frame(w, height=6, bg=self._bg()).pack(fill=tk.X)
        card = tk.Frame(w, bg=self._card_bg(), bd=0, highlightthickness=1, highlightbackground=self._shadow())
        card.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)
        if title:
            tr = tk.Frame(card, bg=self._card_bg()); tr.pack(fill=tk.X, padx=20, pady=(16, 6))
            tk.Label(tr, text=title, font=("Segoe UI", 16, "bold"), bg=self._card_bg(), fg=self._fg()).pack(side=tk.LEFT)
        return card

    def _label(self, parent, text, bold=False, muted=False, size=12):
        font=("Segoe UI", size, "bold" if bold else "normal")
        fg=self._fg_muted() if muted else self._fg()
        return tk.Label(parent, text=text, font=font, bg=self._card_bg(), fg=fg)

    def _entry(self, parent, textvariable=None, width=50, monospace=False, show=None):
        font=("Consolas", 11) if monospace else ("Segoe UI", 11)
        return tk.Entry(parent, textvariable=textvariable, width=width, font=font,
                        relief=tk.FLAT, bd=2, highlightthickness=1,
                        highlightbackground=self.colors['secondary'],
                        bg=self._card_bg(), fg=self._fg(), show=show)

    def _text(self, parent, h, monospace=True):
        font=("Consolas", 10) if monospace else ("Segoe UI", 11)
        return tk.Text(parent, height=h, width=80, font=font, relief=tk.FLAT, bd=2,
                       highlightthickness=1, highlightbackground=self.colors['accent'],
                       bg=self._card_bg(), fg=self._fg(), insertbackground=self._fg())

    def _button(self, parent, label, cmd, kind='success', width=None, emoji=None):
        colors={'success':self.colors['success'],'secondary':self.colors['secondary'],
                'warning':self.colors['warning'],'danger':self.colors['danger']}
        text=f"{emoji}  {label}" if emoji else label
        btn=tk.Button(parent, text=text, command=cmd, bg=colors.get(kind,self.colors['success']),
                      fg='white', activebackground=colors.get(kind,self.colors['success']),
                      activeforeground='white', font=("Segoe UI", 12, "bold"),
                      relief=tk.FLAT, bd=0, padx=22, pady=10, cursor="hand2")
        if width: btn.configure(width=width)
        def lighten(c): m={'#22c55e':'#4ade80','#36D1DC':'#5de4ee','#f59e0b':'#fbbf24','#ef4444':'#f87171'}; return m.get(c,c)
        base=colors.get(kind,self.colors['success'])
        btn.bind("<Enter>", lambda e: btn.configure(bg=lighten(base)))
        btn.bind("<Leave>", lambda e: btn.configure(bg=base))
        return btn

    # ---------- HASH TAB ----------
    def _setup_hashing_tab(self):
        card=self._card(self.hashing_frame, "Hash Generator")
        self._label(card, "Input Text:", bold=True, size=13).pack(anchor='w', padx=20, pady=(10,4))
        self.input_text=tk.Text(card, height=5, width=90, font=("Consolas",11),
                                relief=tk.FLAT, bd=2, highlightthickness=1,
                                highlightbackground=self.colors['secondary'],
                                bg=self._card_bg(), fg=self._fg(), insertbackground=self._fg())
        self.input_text.pack(padx=20, pady=4, fill=tk.X)

        fr=tk.Frame(card, bg=self._card_bg()); fr.pack(fill=tk.X, padx=20, pady=8)
        self._label(fr, "Or Select File:", bold=True, size=13).pack(side=tk.LEFT, padx=(0,10))
        self.input_file_var=tk.StringVar()
        self._entry(fr, self.input_file_var, width=50).pack(side=tk.LEFT, padx=6)
        self._button(fr, "Browse", self.select_file, 'secondary', width=12, emoji="📁").pack(side=tk.LEFT, padx=6)

        r=tk.Frame(card, bg=self._card_bg()); r.pack(fill=tk.X, padx=20, pady=8)
        self._label(r, "Algorithm:", bold=True, size=13).pack(side=tk.LEFT, padx=(0,10))
        self.algo_var=tk.StringVar()
        cb=ttk.Combobox(r, textvariable=self.algo_var, state="readonly", font=("Segoe UI",11), width=25)
        cb["values"]=("SHA-256","SHA-512","BLAKE2b","HMAC-SHA256","HMAC-SHA512","HMAC-BLAKE2b"); cb.current(0); cb.pack(side=tk.LEFT, padx=6)

        self._label(card, "HMAC Key (for HMAC algorithms):", bold=True, size=13).pack(anchor='w', padx=20, pady=(10,4))
        self.key_var=tk.StringVar(); self._entry(card, self.key_var, width=50, show="*").pack(padx=20, pady=4, anchor='w')

        self._button(card, "Generate Hash", self.run_backend, 'success', width=20, emoji="🔐").pack(pady=16)

        self._label(card, "Output:", bold=True, size=13).pack(anchor='w', padx=20, pady=(6,4))
        # Bigger output font & area
        self.output_text=self._text(card, h=10, monospace=True)
        self.output_text.configure(font=("Consolas", 12))
        self.output_text.pack(padx=20, pady=(4,18), fill=tk.BOTH, expand=True)

    # ---------- BENCH TAB ----------
    def _setup_benchmark_tab(self):
        card=self._card(self.benchmark_frame, "Performance Benchmark")
        self._label(card, "Compare hash performance across different file sizes and algorithms",
                    muted=True).pack(padx=20, pady=(0,12), anchor='w')

        self._label(card, "Select Three Files (Small, Medium, Large):", bold=True, size=13)\
            .pack(anchor='w', padx=20, pady=(6,8))
        self.file_paths=[]
        for label in ["Small File","Medium File","Large File"]:
            row=tk.Frame(card, bg=self._card_bg()); row.pack(fill=tk.X, padx=20, pady=6)
            self._label(row, f"{label}:", muted=False).pack(side=tk.LEFT, padx=(0,10))
            var=tk.StringVar(); self._entry(row, var, width=50).pack(side=tk.LEFT, padx=6)
            self._button(row, "Browse", lambda v=var: self.select_file_bench(v),'secondary',width=12,emoji="📂").pack(side=tk.LEFT, padx=6)
            self.file_paths.append(var)

        self._label(card, "HMAC Key:", bold=True, size=13).pack(anchor='w', padx=20, pady=(12,4))
        self.bench_key_var=tk.StringVar(); self._entry(card, self.bench_key_var, width=50, show="*").pack(padx=20, pady=4, anchor='w')

        btn_row=tk.Frame(card, bg=self._card_bg()); btn_row.pack(pady=14)
        self._button(btn_row, "Hash & Store", self.hash_and_store, 'success', width=18, emoji="🔨").pack(side=tk.LEFT, padx=10)
        self._button(btn_row, "Show Graphs", self.show_graphs, 'secondary', width=18, emoji="📊").pack(side=tk.LEFT, padx=10)

        ctrl=tk.Frame(card, bg=self._card_bg()); ctrl.pack(fill=tk.X, padx=20, pady=(6,4))
        self._label(ctrl, "Graph Algorithm (for single-file & avalanche):", bold=True).pack(side=tk.LEFT, padx=(0,10))
        self.graph_algo_var=tk.StringVar(value="SHA-256")
        ttk.Combobox(ctrl, textvariable=self.graph_algo_var, state="readonly",
                     values=("SHA-256","SHA-512","BLAKE2b"), width=20).pack(side=tk.LEFT)

        extra=tk.Frame(card, bg=self._card_bg()); extra.pack(pady=(10,6))
        self._button(extra, "📌 Output Length Graph", self.show_output_length_graph,'secondary',width=22).pack(side=tk.LEFT, padx=8)
        self._button(extra, "🛡️ HMAC Overhead Graph", self.show_hmac_overhead_graph,'secondary',width=22).pack(side=tk.LEFT, padx=8)
        self._button(extra, "🚀 Speed (Single File)", self.show_speed_comparison_single,'secondary',width=22).pack(side=tk.LEFT, padx=8)
        self._button(extra, "🌀 Avalanche (Msg/File)", self.avalanche_menu,'secondary',width=22).pack(side=tk.LEFT, padx=8)

        self._label(card, "Results:", bold=True, size=13).pack(anchor='w', padx=20, pady=(8,4))
        # Bigger results box + larger font
        self.bench_output_text=self._text(card, h=14, monospace=True)
        self.bench_output_text.configure(font=("Consolas", 12))
        self.bench_output_text.pack(padx=20, pady=(4,18), fill=tk.BOTH, expand=True)

    # ---------- VERIFY TAB ----------
    def _setup_verify_tab(self):
        card=self._card(self.verify_frame, "HMAC Verification")
        self._label(card, "Verify file integrity and authenticity using HMAC", muted=True)\
            .pack(padx=20, pady=(0,12), anchor='w')

        fr=tk.Frame(card, bg=self._card_bg()); fr.pack(fill=tk.X, padx=20, pady=8)
        self._label(fr, "File:", bold=True, size=13).pack(side=tk.LEFT, padx=(0,10))
        self.verify_file_var=tk.StringVar(); self._entry(fr, self.verify_file_var, width=50).pack(side=tk.LEFT, padx=6)
        self._button(fr, "Browse", self.select_verify_file, 'secondary', width=12, emoji="📁").pack(side=tk.LEFT, padx=6)

        r=tk.Frame(card, bg=self._card_bg()); r.pack(fill=tk.X, padx=20, pady=8)
        self._label(r, "Algorithm:", bold=True, size=13).pack(side=tk.LEFT, padx=(0,10))
        self.verify_algo_var=tk.StringVar()
        cb=ttk.Combobox(r, textvariable=self.verify_algo_var, state="readonly", font=("Segoe UI",11), width=25)
        cb["values"]=("HMAC-SHA256","HMAC-SHA512","HMAC-BLAKE2b"); cb.current(2); cb.pack(side=tk.LEFT, padx=6)

        self._label(card, "HMAC Key:", bold=True, size=13).pack(anchor='w', padx=20, pady=(10,4))
        self.verify_key_var=tk.StringVar(); self._entry(card, self.verify_key_var, width=50, show="*").pack(padx=20, pady=4, anchor='w')

        self._label(card, "Expected HMAC Digest:", bold=True, size=13).pack(anchor='w', padx=20, pady=(10,4))
        self.verify_hmac_var=tk.StringVar(); e=self._entry(card, self.verify_hmac_var, width=72, monospace=True)
        e.configure(font=("Consolas",10)); e.pack(padx=20, pady=4, anchor='w')

        togg=tk.Frame(card, bg=self._card_bg()); togg.pack(fill=tk.X, padx=20, pady=10)
        self.tamper_var=tk.BooleanVar()
        tk.Checkbutton(togg, text="🔧 Tamper File (append '!')", variable=self.tamper_var, font=("Segoe UI",11,"bold"),
                       bg=self._card_bg(), fg=self.colors['warning'],
                       activebackground=self._card_bg(), activeforeground=self.colors['warning'],
                       selectcolor=self._card_bg(), relief=tk.FLAT, bd=0, anchor='w').pack(anchor='w')

        self._button(card, "Verify HMAC", self.verify_hmac, 'success', width=20, emoji="✓").pack(pady=10)

        self._label(card, "Verification Result:", bold=True, size=13).pack(anchor='w', padx=20, pady=(10,4))
        # Bigger & monospace for hashes
        self.verify_output_text=tk.Text(card, height=8, width=90, font=("Consolas",12),
                                        relief=tk.FLAT, bd=2, highlightthickness=1,
                                        highlightbackground=self.colors['accent'],
                                        bg=self._card_bg(), fg=self._fg(), insertbackground=self._fg())
        self.verify_output_text.pack(padx=20, pady=(4,18), fill=tk.BOTH, expand=True)

    # ---------- FILE PICKERS ----------
    def select_file(self):
        f=filedialog.askopenfilename()
        if f: self.input_file_var.set(f); self.input_text.delete(1.0, tk.END)
    def select_file_bench(self, var):
        f=filedialog.askopenfilename()
        if f: var.set(f)
    def select_verify_file(self):
        f=filedialog.askopenfilename()
        if f: self.verify_file_var.set(f)

    # ---------- BACKEND I/O ----------
    def _resolve_backend_path(self, name):
        if getattr(sys,'frozen',False) and hasattr(sys,'_MEIPASS'):
            cand=os.path.join(sys._MEIPASS, name)
            if os.path.exists(cand): return cand
        base=os.path.dirname(os.path.abspath(sys.argv[0]))
        return os.path.join(base, name)

    def _parse_backend_output(self, stdout):
        out={'hash_value':None,'time_taken':None,'memory_used':None}
        lines=[l.strip() for l in stdout.splitlines() if l.strip()]
        for l in lines:
            m=re.search(r'([0-9a-fA-F]{32,})', l)
            if m: out['hash_value']=m.group(1).lower(); break
            if ':' in l and any(k in l.lower() for k in ['hash','digest']):
                parts=l.split(':',1)
                if len(parts)==2 and re.fullmatch(r'[0-9a-fA-F]{32,}', parts[1].strip()):
                    out['hash_value']=parts[1].strip().lower(); break
        for l in lines:
            if 'time' in l.lower():
                m=re.search(r'([0-9]*\.?[0-9]+)', l)
                if m:
                    try: out['time_taken']=float(m.group(1)); break
                    except: pass
        for l in lines:
            if 'memory' in l.lower():
                m=re.search(r'([0-9]+)', l)
                if m:
                    try: out['memory_used']=int(m.group(1)); break
                    except: pass
        return out

    def run_backend(self):
        algo=self.algo_var.get()
        text=self.input_text.get(1.0, tk.END).strip()
        fpath=self.input_file_var.get().strip()
        key=self.key_var.get().strip() if "HMAC" in algo else None
        self.output_text.delete(1.0, tk.END)

        if not algo: return messagebox.showwarning("Input Error","Select an algorithm.")
        if not text and not fpath: return messagebox.showwarning("Input Error","Enter text or select a file.")
        if "HMAC" in algo and not key: return messagebox.showwarning("Input Error","HMAC requires a non-empty key.")
        if not os.path.exists(self.backend_path):
            self.output_text.insert(tk.END, f"Error: backend executable not found at {self.backend_path}"); return

        args=[self.backend_path, algo]; args.extend(["-f", fpath]) if fpath else args.append(text)
        if key: args.append(key)
        try:
            r=subprocess.run(args, capture_output=True, text=True, timeout=60, shell=False)
            if r.returncode!=0:
                self.output_text.insert(tk.END, f"Error: {r.stderr.strip() or 'Unknown error'}\nReturn Code: {r.returncode}")
                return
            self.output_text.insert(tk.END, r.stdout)
        except subprocess.TimeoutExpired:
            self.output_text.insert(tk.END, "Error: Backend execution timed out")
        except Exception as e:
            self.output_text.insert(tk.END, f"Execution Error: {e}")

    def hash_and_store(self):
        files=[v.get().strip() for v in self.file_paths if v.get().strip()]
        if len(files)<3: return messagebox.showwarning("Input Error","Select three files.")
        key=self.bench_key_var.get().strip()
        if not key: return messagebox.showwarning("Input Error","HMAC requires a non-empty key.")
        algos=["SHA-256","SHA-512","BLAKE2b","HMAC-SHA256","HMAC-SHA512","HMAC-BLAKE2b"]
        self.bench_output_text.delete(1.0, tk.END); self.bench_output_text.insert(tk.END, "Hashing and storing...\n")
        if not os.path.exists(self.backend_path):
            self.bench_output_text.insert(tk.END, f"Error: backend executable not found at {self.backend_path}\n"); return

        for path in files:
            if not os.path.exists(path):
                self.bench_output_text.insert(tk.END, f"Error: File {path} not found\n"); continue
            fsize=os.path.getsize(path)
            for a in algos:
                args=[self.backend_path, a, "-f", path]
                if "HMAC" in a: args.append(key)
                try:
                    r=subprocess.run(args, capture_output=True, text=True, timeout=60)
                    if r.returncode!=0:
                        self.bench_output_text.insert(tk.END, f"Error for {a} on {path}: {r.stderr}\n"); continue
                    p=self._parse_backend_output(r.stdout)
                    if p['hash_value'] is None:
                        self.bench_output_text.insert(tk.END, f"Warning: Could not parse hash for {a} on {os.path.basename(path)}\n"); continue
                    t=float(p['time_taken'] or 0.0); mem=int(p['memory_used'] or 0)
                    self.cursor.execute(
                        "INSERT INTO hash_results (algorithm,file_size,hash_value,time_taken,memory_used) VALUES (%s,%s,%s,%s,%s)",
                        (a, fsize, p['hash_value'], t, mem)
                    ); self.db.commit()
                    self.bench_output_text.insert(tk.END, f"{a} on {os.path.basename(path)}: Time={t}s, Memory={mem}B\n")
                except Exception as e:
                    self.bench_output_text.insert(tk.END, f"Error for {a} on {path}: {e}\n")
        self.bench_output_text.insert(tk.END, "\n✓ Done! Click 'Show Graphs' to visualize.\n")

    def show_graphs(self):
        try:
            self.cursor.execute("SELECT algorithm,file_size,time_taken,memory_used FROM hash_results ORDER BY file_size")
            rows=self.cursor.fetchall()
        except Exception as e:
            return messagebox.showerror("DB Error", f"Failed to read results: {e}")
        if not rows: return messagebox.showwarning("No Data","Hash and store data first.")

        algos=["SHA-256","SHA-512","BLAKE2b","HMAC-SHA256","HMAC-SHA512","HMAC-BLAKE2b"]
        data={a:{} for a in algos}
        for a,fs,t,m in rows:
            data.setdefault(a,{}); data[a].setdefault(fs, {'times':[], 'mems':[]})
            if t is not None: data[a][fs]['times'].append(float(t))
            if m is not None: data[a][fs]['mems'].append(int(m))
        sizes=sorted({fs for a in data for fs in data[a].keys()})
        if not sizes: return messagebox.showwarning("No Data","No file size buckets found.")

        avg_t={}; avg_m={}
        for a in algos:
            tr=[]; mr=[]
            for s in sizes:
                b=data.get(a,{}).get(s, {'times':[], 'mems':[]})
                tr.append(float(np.mean(b['times'])) if b['times'] else 0.0)
                mr.append(float(np.mean(b['mems'])) if b['mems'] else 0.0)
            avg_t[a]=tr; avg_m[a]=mr

        win=tk.Toplevel(self); win.title("Benchmark Visualizations"); win.geometry("1160x860"); win.configure(bg=self._bg())

        fig1,ax1=plt.subplots(figsize=(11,4.6)); x=np.arange(len(sizes))
        for a in algos: ax1.plot(x, avg_t[a], marker='o', label=a)
        ax1.set_xlabel("File Size (bytes)"); ax1.set_ylabel("Avg Time (s)"); ax1.set_title("Hashing Time by Algorithm and File Size")
        ax1.set_xticks(x); ax1.set_xticklabels([str(s) for s in sizes]); ax1.grid(True, linestyle='--', linewidth=0.5, alpha=0.5)
        ax1.legend(fontsize=8, ncols=3, loc='upper left')
        c1=FigureCanvasTkAgg(fig1, master=win); c1.draw(); c1.get_tk_widget().pack(fill=tk.BOTH, expand=True, padx=12, pady=(12,6))

        fig2,ax2=plt.subplots(figsize=(11,4.6))
        for a in algos: ax2.plot(x, avg_m[a], marker='o', label=a)
        ax2.set_xlabel("File Size (bytes)"); ax2.set_ylabel("Avg Memory (bytes)"); ax2.set_title("Memory Usage by Algorithm and File Size")
        ax2.set_xticks(x); ax2.set_xticklabels([str(s) for s in sizes]); ax2.grid(True, linestyle='--', linewidth=0.5, alpha=0.5)
        ax2.legend(fontsize=8, ncols=3, loc='upper left')
        c2=FigureCanvasTkAgg(fig2, master=win); c2.draw(); c2.get_tk_widget().pack(fill=tk.BOTH, expand=True, padx=12, pady=(6,12))

    # ----- EXTRA GRAPHS -----
    def show_output_length_graph(self):
        labels=["SHA-256","SHA-512","BLAKE2b"]; sizes=[256,512,512]
        win=tk.Toplevel(self); win.title("Hash Output Length Comparison"); win.geometry("800x500"); win.configure(bg=self._bg())
        fig,ax=plt.subplots(figsize=(8.5,4.5)); ax.bar(labels, sizes)
        ax.set_ylabel("Digest Length (bits)"); ax.set_title("Output Length by Algorithm")
        ax.grid(axis='y', linestyle='--', linewidth=0.5, alpha=0.5)
        c=FigureCanvasTkAgg(fig, master=win); c.draw(); c.get_tk_widget().pack(fill=tk.BOTH, expand=True, padx=12, pady=12)

    def _run_backend_for_text(self, algo, text, key=None):
        if not os.path.exists(self.backend_path): raise FileNotFoundError(self.backend_path)
        args=[self.backend_path, algo, text]
        if key: args.append(key)
        r=subprocess.run(args, capture_output=True, text=True, timeout=60, shell=False)
        if r.returncode!=0: raise RuntimeError(r.stderr.strip() or "Backend error")
        return self._parse_backend_output(r.stdout)

    def _run_backend_for_file(self, algo, path, key=None):
        if not os.path.exists(self.backend_path): raise FileNotFoundError(self.backend_path)
        if not os.path.exists(path): raise FileNotFoundError(path)
        args=[self.backend_path, algo, "-f", path]
        if key: args.append(key)
        r=subprocess.run(args, capture_output=True, text=True, timeout=60, shell=False)
        if r.returncode!=0: raise RuntimeError(r.stderr.strip() or "Backend error")
        return self._parse_backend_output(r.stdout)

    def show_hmac_overhead_graph(self):
        f=filedialog.askopenfilename(title="Select file to compare Normal vs HMAC")
        if not f: return
        key=self.bench_key_var.get().strip()
        if not key: return messagebox.showwarning("Missing Key","Enter HMAC Key (Benchmark tab) before running this graph.")
        base=["SHA-256","SHA-512","BLAKE2b"]; hmacs=["HMAC-SHA256","HMAC-SHA512","HMAC-BLAKE2b"]
        nt, ht=[], []
        try:
            for a in base:  nt.append(float(self._run_backend_for_file(a, f).get('time_taken') or 0.0))
            for a in hmacs: ht.append(float(self._run_backend_for_file(a, f, key=key).get('time_taken') or 0.0))
        except Exception as e: return messagebox.showerror("Backend Error", str(e))
        win=tk.Toplevel(self); win.title("HMAC Overhead (Time)"); win.geometry("980x520"); win.configure(bg=self._bg())
        fig,ax=plt.subplots(figsize=(10,4.6)); x=np.arange(len(base)); w=0.35
        ax.bar(x-w/2, nt, w, label="Normal"); ax.bar(x+w/2, ht, w, label="HMAC")
        ax.set_xticks(x); ax.set_xticklabels(base); ax.set_ylabel("Time (s)")
        ax.set_title(f"HMAC Overhead on {os.path.basename(f)}"); ax.legend()
        ax.grid(axis='y', linestyle='--', linewidth=0.5, alpha=0.5)
        c=FigureCanvasTkAgg(fig, master=win); c.draw(); c.get_tk_widget().pack(fill=tk.BOTH, expand=True, padx=12, pady=12)

    def show_speed_comparison_single(self):
        f=filedialog.askopenfilename(title="Select one file for speed comparison")
        if not f: return
        algos=["SHA-256","SHA-512","BLAKE2b"]; times=[]
        try:
            for a in algos: times.append(float(self._run_backend_for_file(a, f).get('time_taken') or 0.0))
        except Exception as e: return messagebox.showerror("Backend Error", str(e))
        win=tk.Toplevel(self); win.title("Algorithm Speed (Single File)"); win.geometry("900x520"); win.configure(bg=self._bg())
        fig,ax=plt.subplots(figsize=(9.5,4.6)); ax.bar(algos, times)
        ax.set_ylabel("Time (s)"); ax.set_title(f"Hashing Time by Algorithm on {os.path.basename(f)}")
        ax.grid(axis='y', linestyle='--', linewidth=0.5, alpha=0.5)
        c=FigureCanvasTkAgg(fig, master=win); c.draw(); c.get_tk_widget().pack(fill=tk.BOTH, expand=True, padx=12, pady=12)

    def avalanche_menu(self):
        menu=tk.Toplevel(self); menu.title("Avalanche Effect – Choose Mode"); menu.geometry("420x200"); menu.configure(bg=self._bg())
        tk.Label(menu, text="Choose Avalanche Mode", font=("Segoe UI",14,"bold"),
                 bg=self._bg(), fg=self._fg()).pack(pady=10)
        self._button(menu, "A) Two Messages (manual)", lambda: [menu.destroy(), self.avalanche_messages()],
                     'success', width=28, emoji="📝").pack(pady=8)
        self._button(menu, "C) Two Files (select files)", lambda: [menu.destroy(), self.avalanche_files()],
                     'secondary', width=28, emoji="📁").pack(pady=4)

    def _bit_diff_count(self, h1, h2):
        h1=h1.strip().lower(); h2=h2.strip().lower(); L=max(len(h1), len(h2))
        h1=h1.zfill(L); h2=h2.zfill(L); b1=bytes.fromhex(h1); b2=bytes.fromhex(h2)
        return sum(((x^y).bit_count() for x,y in zip(b1,b2)))

    def avalanche_messages(self):
        algo=self.graph_algo_var.get().strip() or "SHA-256"
        win=tk.Toplevel(self); win.title(f"Avalanche (Messages) – {algo}"); win.geometry("780x560"); win.configure(bg=self._bg())
        frm=tk.Frame(win,bg=self._bg()); frm.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)
        tk.Label(frm, text=f"Algorithm: {algo}", font=("Segoe UI",12,"bold"), bg=self._bg(), fg=self._fg()).pack(anchor='w', pady=(0,6))
        tk.Label(frm, text="Message 1:", bg=self._bg(), fg=self._fg()).pack(anchor='w')
        m1=tk.Text(frm, height=4, font=("Consolas",11), bg=self._card_bg(), fg=self._fg(), insertbackground=self._fg()); m1.pack(fill=tk.X, pady=(2,10))
        tk.Label(frm, text="Message 2:", bg=self._bg(), fg=self._fg()).pack(anchor='w')
        m2=tk.Text(frm, height=4, font=("Consolas",11), bg=self._card_bg(), fg=self._fg(), insertbackground=self._fg()); m2.pack(fill=tk.X, pady=(2,10))
        out=self._text(frm, h=10); out.configure(font=("Consolas",12)); out.pack(fill=tk.BOTH, expand=True, pady=(8,0))
        def run():
            t1=m1.get(1.0, tk.END).rstrip("\n"); t2=m2.get(1.0, tk.END).rstrip("\n")
            out.delete(1.0, tk.END)
            if not t1 or not t2: out.insert(tk.END, "Enter both messages."); return
            try:
                d1=self._run_backend_for_text(algo, t1).get('hash_value'); d2=self._run_backend_for_text(algo, t2).get('hash_value')
                bits=self._bit_diff_count(d1 or "", d2 or "")
                out.insert(tk.END, f"Hash 1:\n{d1}\n\nHash 2:\n{d2}\n\nBit differences: {bits}\n")
                fig,ax=plt.subplots(figsize=(7.5,3.3)); ax.bar(["Bits Changed"], [bits])
                ax.set_ylabel("Count"); ax.set_title("Avalanche Effect – Bit Differences")
                ax.grid(axis='y', linestyle='--', linewidth=0.5, alpha=0.5)
                canv=FigureCanvasTkAgg(fig, master=frm); canv.draw(); canv.get_tk_widget().pack(fill=tk.X, pady=8)
            except Exception as e: out.insert(tk.END, f"Error: {e}")
        self._button(frm, "Compute Avalanche", run, 'success', width=22, emoji="⚡").pack(pady=6)

    def avalanche_files(self):
        algo=self.graph_algo_var.get().strip() or "SHA-256"
        f1=filedialog.askopenfilename(title="Select File 1 for Avalanche")
        if not f1: return
        f2=filedialog.askopenfilename(title="Select File 2 for Avalanche")
        if not f2: return
        win=tk.Toplevel(self); win.title(f"Avalanche (Files) – {algo}"); win.geometry("820x520"); win.configure(bg=self._bg())
        frm=tk.Frame(win,bg=self._bg()); frm.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)
        out=self._text(frm, h=12); out.configure(font=("Consolas",12)); out.pack(fill=tk.BOTH, expand=True, pady=(8,0))
        try:
            d1=self._run_backend_for_file(algo, f1).get('hash_value'); d2=self._run_backend_for_file(algo, f2).get('hash_value')
            bits=self._bit_diff_count(d1 or "", d2 or "")
            out.insert(tk.END, f"File 1: {os.path.basename(f1)}\nHash:\n{d1}\n\nFile 2: {os.path.basename(f2)}\nHash:\n{d2}\n\nBit differences: {bits}\n")
            fig,ax=plt.subplots(figsize=(7.5,3.3)); ax.bar(["Bits Changed"], [bits])
            ax.set_ylabel("Count"); ax.set_title("Avalanche Effect – Bit Differences (Files)")
            ax.grid(axis='y', linestyle='--', linewidth=0.5, alpha=0.5)
            canv=FigureCanvasTkAgg(fig, master=frm); canv.draw(); canv.get_tk_widget().pack(fill=tk.X, pady=8)
        except Exception as e:
            out.insert(tk.END, f"Error: {e}")

    # ---------- VERIFY HMAC ----------
    def verify_hmac(self):
        fpath=self.verify_file_var.get().strip()
        algo=self.verify_algo_var.get().strip()
        key=self.verify_key_var.get().strip()
        expected=self.verify_hmac_var.get().strip().lower()
        self.verify_output_text.delete(1.0, tk.END)

        if not fpath: return self.verify_output_text.insert(tk.END, "Select a file.")
        if not os.path.exists(fpath): return self.verify_output_text.insert(tk.END, f"File not found: {fpath}")
        if not algo: return self.verify_output_text.insert(tk.END, "Select an algorithm.")
        if not key: return self.verify_output_text.insert(tk.END, "Enter HMAC key.")
        if not expected: return self.verify_output_text.insert(tk.END, "Enter expected HMAC digest.")
        if not os.path.exists(self.backend_path): return self.verify_output_text.insert(tk.END, f"Backend not found: {self.backend_path}")

        target=fpath; temp_dir=None
        try:
            if self.tamper_var.get():
                temp_dir=tempfile.mkdtemp(prefix="simulock_"); target=os.path.join(temp_dir, os.path.basename(fpath))
                shutil.copy2(fpath, target)
                with open(target, "ab") as fp: fp.write(b"!")
            args=[self.backend_path, algo, "-f", target, key]
            r=subprocess.run(args, capture_output=True, text=True, timeout=60, shell=False)
            if r.returncode!=0: self.verify_output_text.insert(tk.END, f"Backend Error: {r.stderr.strip() or 'Unknown'}"); return
            parsed=self._parse_backend_output(r.stdout)
            actual=(parsed.get('hash_value') or "").lower()
            self.verify_output_text.insert(tk.END, f"Expected:\n{expected}\n\nActual:\n{actual}\n\n")
            if actual and expected.replace(" ","")==actual.replace(" ",""):
                self.verify_output_text.insert(tk.END, "✅ Verification PASSED: digests match.\n")
            else:
                self.verify_output_text.insert(tk.END, "❌ Verification FAILED: digests do not match.\n")
        except subprocess.TimeoutExpired:
            self.verify_output_text.insert(tk.END, "Error: Backend execution timed out")
        except Exception as e:
            self.verify_output_text.insert(tk.END, f"Verification Error: {e}")
        finally:
            if temp_dir and os.path.isdir(temp_dir): shutil.rmtree(temp_dir, ignore_errors=True)

    # ---------- LIFECYCLE ----------
    def on_close(self):
        try:
            if hasattr(self,'cursor') and self.cursor: self.cursor.close()
            if hasattr(self,'db') and self.db: self.db.close()
        except: pass
        self.destroy()

if __name__ == "__main__":
    app=HashApp()
    app.mainloop()
