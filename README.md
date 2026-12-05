![Criptify](media/banner.png)

# File encryption for Windows

Encrypt or decrypt a batch of files on your computer with a key or password. Criptify verifies every output before making it available and keeps originals by default.

[GitHub Releases](https://github.com/xry1ch/Criptify/releases) · [MIT License](LICENSE)

## Install and launch

1. Install Python 3.10 or later with Tcl/Tk. The launcher can use `python` or `py -3`.
2. Extract `Criptify-Windows.zip` to a folder you can write to.
3. Run `install.bat` once with internet access to install the tested dependencies in a local `.venv`. Open `launch.bat` to start Criptify.

## From file selection to verified output

![Choose files, provide a credential, and get verified output](media/criptify-workflow.svg)

### 1. Choose the files

Open **Encrypt files…** or **Decrypt files…** and select a batch. For decryption, select files ending in `.enc`.

![Criptify home screen with the Encrypt files and Decrypt files actions](media/criptify-home.png)

### 2. Enter a key or password

| Choose | Encrypt | Decrypt |
| --- | --- | --- |
| **Key** | Generate a key, paste an existing key, or load a `.key` file. | Paste or load the original key, including for legacy Fernet files. |
| **Password** | Enter and confirm a password of at least 12 characters. | Enter the original password exactly as entered during encryption. |

Keep the original credential somewhere you can retrieve it. Exported `.key` files store the secret in plaintext. Keep them separately and restrict access.

<p align="center">
  <a href="media/criptify-encrypt.png"><img src="media/criptify-encrypt.png" width="400" alt="Password entry and confirmation for a two-file encryption batch"></a>
</p>

### 3. Review the results

Each row reports the output, error, or removal warning. Outputs go next to the source files. Encryption adds `.enc` and decryption removes it, including uppercase `.ENC`. Filenames stay visible. A destination that already exists is left intact.

![Batch results with two verified outputs and their originals kept](media/criptify-results.png)

## Compatibility and file safety

- **Current format.** Criptify v1 uses libsodium secretstream (XChaCha20-Poly1305) to authenticate the header and every chunk, including a required final chunk. It streams in 1 MiB chunks with bounded memory. Passwords use Argon2id with a random 16-byte salt, 64 MiB of memory, 3 iterations, and 4 lanes.
- **Legacy format.** Original Fernet `.enc` files open with their original keys. Fernet authenticates the complete message in memory, so encoded tokens are limited to 64 MiB. Earlier Criptify versions cannot open v1 files.
- **Verified outputs.** Criptify writes to a private temporary file, synchronizes it, and checks it before publishing. On Windows, Criptify uses exclusive locks and grants the current user and SYSTEM access to outputs through a protected ACL. POSIX uses mode `0600` and advisory locks.
- **Supported inputs.** Regular files with one hard link and a main data stream. Criptify rejects symbolic links, reparse points, device paths, and alternate-stream paths.

### Optional original removal

After you enable and confirm removal, Criptify waits for a verified output, then overwrites the original with zeros and verifies the overwrite before removing it. An overwrite failure can leave the original partially overwritten. Criptify reports the failure and leaves the verified output available.

Logical overwriting is best effort. SSD/NVMe remapping, snapshots, backups, previous copies, and metadata can retain traces. On Windows, Criptify refuses to overwrite compressed, sparse, or EFS-encrypted files and files with alternate data streams. [NIST media sanitization guidance](https://csrc.nist.gov/pubs/sp/800/88/r2/final) · [Microsoft SDelete documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sdelete)

## Development

Run the test suite after installation from the project directory.

```bat
.venv\Scripts\python.exe -B -m unittest discover -s tests -v
```

Tests create synthetic files in `work/` or `CRIPTIFY_TEST_WORK_DIR`. Restricted Windows environments may skip GUI or symbolic-link tests when Tcl/Tk or privileges are unavailable. `requirements.txt` lists supported ranges and `requirements-lock.txt` pins the versions installed by `install.bat`.
