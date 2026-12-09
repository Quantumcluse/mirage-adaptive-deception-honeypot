import asyncio, re

PAT = re.compile(r"IP (\d+\.\d+\.\d+\.\d+)\.\d+ > \d+\.\d+\.\d+\.\d+\.(\d+): Flags \[S\]")


async def syn_sensor(emit, ignore_ports):
    """Passive IDS: inbound SYN-only packets via tcpdump, excluding decoy ports."""
    proc = await asyncio.create_subprocess_exec(
        "tcpdump", "-l", "-nn", "-i", "any", "-Q", "in",
        "tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn",
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
    )
    async for raw in proc.stdout:
        m = PAT.search(raw.decode(errors="replace"))
        if m and int(m[2]) not in ignore_ports:
            emit({"type": "syn", "src": m[1], "port": int(m[2])})
