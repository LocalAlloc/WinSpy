# WinSpy

This is a malware I created during my inactivity of over 2 years from the malware community.

## Sources
*(Thanks so much for making this code free to use! ❤️)*

- [EfiGuard](https://github.com/mattiwatti/efiguard)
- [r77-rootkit](https://github.com/bytecode77/r77-rootkit) — *(Dead now :()*
- [Chaos-Rootkit](https://github.com/ZeroMemoryEx/Chaos-Rootkit)
- [al-khaser](https://github.com/ayoubfaouzi/al-khaser)

# There is explanation of the Files in The End. 

# /* Small Note By The Author. */

This malware was created by LocalAll0c. A small recount of the malware. It is based on a "r77" like rootkit. It has overall 2 rootkits.

One's the usermode rootkit and one's the kernel mode rootkit. It pretends to only be a usermode rootkit. To trick AV/EDR Solutions. What it truly hides.

Is truly dark. Underneath the hood it runs an "al-khaser" like test system.That evaluates the system it's running in. If the deems the system to be too risky.

It has an intelligent system with a rating of 0 to 100. If it exceeds 60.

It cleanly exits, and uninstalls itself. If all the tests have passed. The second actual stage begins. It checks if it can load a driver. (Running in handicap mode or not.)

Handicap mode is a mode developed to run in a system with only the usermode rootkit. There's not much activity. No actual payloads are run. This is turned on if HVCI is enabled.

If only secure boot is present it can load the driver but not the bootkit. So it's like a secondary handicap mode. For now implementation only enables a fallback handicap mode.

If handicap mode is turned off. It loads a driver into kernel memory, it uses a BYOVD Vulnerability. With advanced signature scanning. to temporarily disable DSE.

Tests show that this successfully manages to evade PatchGuard. If the driver is not actively performing Process hiding. Everything else seems to run normally.

After a reboot, it installs a bootkit. That now handles driver loading. It deals with patchguard, and it's completely bypassed. We have no exceptions there.

The program heavily relies on the driver for almost all tasks, process hiding, etc.. This is so good. We even managed to fool ZwQueryInformationProcess.

Finally handicap mode or not the program loads a stealth miner. The most impressive feature of this malware is not the UAC Bypass techniques, AV/EDR Unhooking.

Killing all callbacks or ETW. In my opinion it's the distributed watchdog it implements. It works kind of like a ping p0ng game. The reflective DLL injected into every process.

Becomes a part of the malware. Resurrecting the malware if it dies. It is scattered into every process randomly. Even I don't know which process the malware selects. This is implemented with 0 CPU Overhead!(I mean maybe lol?)

There may be a lot of bugs in the source code. I may not be perfect in my work. But all the features mentioned above have been tested thoroughly. (Compile and try it yourself :DD)

I do not want to use the word complete yet. Because the world is full knowledge waiting to be implemented. (HAHA I LIKE BEING HUMBLE)

So far this is the work I have been able to produce.

# Whatever I wrote might be a overhaul.

So verify it yourself. The Creator is not responsible for any "illegal" use of this code. It is purely for educational purposes **only**.
