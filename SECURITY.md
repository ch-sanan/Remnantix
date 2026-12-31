# Security Policy

## Supported versions

| Version | Gets security fixes |
|---|---|
| 3.2.0 (newest) | yes |
| older | no, please update |

## Report a security problem

Please do not write the details into a public issue.

1. On the GitHub page of Remnantix open **Security** and click **Report a vulnerability**. Only you and the author can read it.
2. If you do not see that button, open an issue with the title `Security contact` and **no details**. The author will then agree on a
   private way with you.

Please write:

- the version of Remnantix and of Autopsy, and whether you use Windows or Kali Linux
- what happens, and the steps to see it again
- which kind of file causes it

**Never send real evidence.** Describe the file, or make a small test disk without personal data.

## What is a security problem

- A prepared disk, log or file name that makes Remnantix run code, write outside the case, or stop Autopsy.
- Text from the evidence that becomes active content in the HTML report.
- A weakness in the scripts in the folder `kali`.

Tampering that was not found, or a finding that is wrong, is a normal bug. Please open a public issue for it, also without real evidence.

## What Remnantix does on your computer

- It opens no internet connections and starts no other programs.
- It reads the evidence only through Autopsy. It writes its results into the Autopsy case, and one HTML page when you generate the report.
- Text from the evidence is escaped before it goes into the HTML report.
- The Kali installer uses `sudo` only to install packages from Kali. It downloads Autopsy from its official page and stops if the SHA-256
  checksum is not the official one.

## Check the plugin file

The plugin is not signed, so Autopsy shows a warning when you install it. Download it only from
https://github.com/ch-sanan/Remnantix and compare the checksum if you got it in another way.

SHA-256 of `remnantix-3.2.0.nbm`:

```
06349aa7fe536a1136786e3653671d05dcab75ca0bebb5fb1010851785b29a1f
```

On Windows (PowerShell): `Get-FileHash remnantix-3.2.0.nbm`. On Kali: `sha256sum remnantix-3.2.0.nbm`.
