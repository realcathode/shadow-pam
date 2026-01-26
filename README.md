>   This project is published strictly for **educational and defensive research purposes**. It demonstrates how userland authentication flows can be subverted via dynamic linking abuse. Do **not** deploy this on systems you do not own or have explicit permission to test.

## Linux PAM Conversation Hijacker (PoC)

This project implements a userland persistence module (post-exploitation) for a rootkit, targeting the Linux authentication subsystem.

The PoC operates by hooking into the dynamic linking process of the target application, such as `sudo`.

By intercepting the `pam_start` and `pam_authenticate` symbols via `ld.so.preload`, this tool inserts an intermediary function into the user interaction.

### Conversation Hijack

This method is targeting I/O rather than the verification implementation.
* **Target:** `pam_start` is responsible for initializing the PAM session. It accepts a `struct pam_conv`, which contains the function pointer used by the application to prompt the user. Use `ltrace` with a copy of a binary in a user fs to see all the relevant library calls.
* **Technique:** The hook intercepts `pam_start`, saves the original conversation structure, and replaces it with a malicious `shadow_conv` before passing control to the real PAM library.

### Intermediary Function
When PAM requires user input, it calls the injected conversation function instead of the application's default handler. The proxy calls the original application function to ensure the user sees the prompt and interaction flows as usual. When receiving the user's input, the proxy inspects the response buffer. If the input matches the defined `SHADOW_STEP` (the custom password), a hidden session flag is set in memory.

### Bypass Decision
The system proceeds to verify the password hash. If the `SHADOW_STEP` was used, this verification will naturally fail. The `pam_authenticate` hook checks the session flag set by the proxy. If the flag is active, the hook ignores the authentication failure and forces a return code of `PAM_SUCCESS`. (This may show failed login attempts in logs)

## Installation and Usage

### Prerequisites
* GCC compiler
* PAM development headers - `libpam0g-dev`

### Compilation
```bash
# Compile the source code into a shared object with PIE:
gcc -shared -fPIC shadow-pam.c -o libwhatever.so -ldl
```
