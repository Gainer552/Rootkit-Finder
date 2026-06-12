Rootkit Finder
An optimized Blue Team triage and host-containment forensic script designed for Linux systems (with a specific focus on lean, hardened environments like Arch Linux). It scans low-level kernel vectors, process maps, and interface structures to identify inconsistencies that indicate rootkit presence, system call manipulations, or unauthorized sniffing.

Version 4 incorporates smart contextual filtering to reduce false positives stemming from noisy desktop subsystems, transient kernel state flips, and real-time process management.

Technical Features & Vectors Audited
1. Process Vector (Unhiding Hidden PIDs)
Mechanic: Compares raw process IDs discovered under the filesystem root /proc against the process structures returned by user-space utilities (ps). A PID visible in /proc but missing from ps typically indicates system call hooking (such as a rootkit hijacking getdents).

Noise Filtering: Includes a validation pass that catches transient race conditions. It parses /proc/$pid/cmdline and /proc/$pid/cgroup to whitelist known noisy or ephemeral user-slice threads (such as PipeWire's module-rt real-time audio scheduling workers) that cycle rapidly under heavy CPU or memory load.

2. LKM Vector (Loadable Kernel Module Verification)
Mechanic: Cross-references active kernel structures listed in sysfs (/sys/module/) with the exposed loadable modules registry (/proc/modules). Discrepancies point toward unlinked modules or manipulated list nodes (e.g., list_del kernel hooks hiding a rootkit).

Noise Filtering: Explicitly checks for the existence of /sys/module/$mod/initstate to filter out statically compiled, built-in kernel components, ensuring alerts are only generated for genuine dynamically loaded LKMs.

3. Syscall Interface Vector (Refined Kernel Taint Analysis)
Mechanic: Inspects /proc/sys/kernel/tainted to detect structural integrity mutations.

Noise Filtering: Performs a bitwise validation pass. If the taint is solely driven by a forced module unlinking event (Bit value 4 / TAINT_FORCED_MODULE_UNLOAD), the threat tier drops to MINOR to account for standard testing, debugging, or hardware power-management suspend/resume loops.

4. Network Vector (Promiscuity Auditing)
Mechanic: Evaluates network layer structures via ip link to catch physical or virtual interfaces running in PROMISC mode, exposing unprivileged packet sniffer loops or rogue packet capture implants.

Requirements & Dependencies
• OS: Linux (Tested and optimized on Hardened Arch Linux)
• Privileges: root access (Required to parse privileged /proc files, /sys/module/ contexts, and network interface configurations).
• Dependencies: Standard core utilities (bash, awk, find, comm, ip, grep).

Usage
Clone or download the script to your defensive toolkit path.

• Mark the script as executable: chmod +x rootkit_finder.sh
• Execute the script with root privileges: sudo rootkit_finder.sh

Output Artifacts
The script outputs a clean, colorized forensic matrix directly to the standard terminal buffer. Simultaneously, an untainted, non-colorized file artifact named Rootkits_Found.txt is generated in the working directory for ingestion into SIEMs, incident logs, or defensive forensic collections.

Disclaimer & Limitation of Liability
LEGAL DISCLAIMER: THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.  

IN NO EVENT SHALL THE DEVELOPER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE. THE DEVELOPER ASSUMES ABSOLUTELY NO LIABILITY FOR SYSTEM INSTABILITY, DATA LOSS, FALSE NEGATIVES, OR MISINTERPRETATIONS OF SYSTEM LOGS ARISING FROM THE USE OR MISUSE OF THIS UTILITY. Run strictly within validated testing or authorization boundaries.