import subprocess
import os
import shutil
import time

CHROME = r'C:\Program Files\Google\Chrome\Application\chrome.exe'
AUDIO_PATH = os.path.abspath('docs/pegbit_witness_2min_walkthrough.mp3')
OUTPUT_VIDEO = os.path.abspath('docs/pegbit_witness_2min_walkthrough.mp4')
FRAMES_DIR = os.path.abspath('build_video_frames')

os.makedirs(FRAMES_DIR, exist_ok=True)

# Define the scenes corresponding exactly to WALKTHROUGH_SCRIPT_2MIN.md
# Total audio duration is ~140.9 seconds
scenes = [
    {
        "id": "scene1_problem",
        "url": f"file:///{os.path.abspath('dist/home.html').replace('\\', '/')}",
        "duration": 22,
        "title": "Autonomous AI & The Mutable Logging Problem",
        "sub": "When agents make decisions, standard cloud logs can be modified by DBAs."
    },
    {
        "id": "scene2_architecture",
        "url": f"file:///{os.path.abspath('dist/home.html').replace('\\', '/')}",
        "duration": 34,
        "title": "Split-Plane Architecture & Local Sovereignty",
        "sub": "Raw data stays in your VPC. Deterministic SHA-256 Merkle proofs seal decisions."
    },
    {
        "id": "scene3_console_breakout",
        "url": f"file:///{os.path.abspath('dist/console/index.html').replace('\\', '/')}",
        "duration": 40,
        "title": "Live Interception & Rogue Agent Breakout Containment",
        "sub": "Real-time SOAR kill-switch halts defense evasion before execution."
    },
    {
        "id": "scene4_verifier",
        "url": f"file:///{os.path.abspath('dist/verifier/index.html').replace('\\', '/')}",
        "duration": 30,
        "title": "Zero-Trust Independent Offline Verifier",
        "sub": "Auditors independently prove Merkle integrity offline in any browser."
    },
    {
        "id": "scene5_closing",
        "url": f"file:///{os.path.abspath('dist/home.html').replace('\\', '/')}",
        "duration": 15,
        "title": "PegBit Witness™ — Built for Human Agency",
        "sub": "Live in Staging · Establishing the Open Standard for AI Accountability"
    }
]

print("1. Capturing high-resolution browser scene frames...")

for idx, s in enumerate(scenes, 1):
    out_file = os.path.join(FRAMES_DIR, f"{s['id']}.png")
    cmd = [
        CHROME,
        '--headless=new',
        '--disable-gpu',
        '--virtual-time-budget=4000',
        f'--screenshot={out_file}',
        '--window-size=1920,1080',
        s['url']
    ]
    subprocess.run(cmd, capture_output=True)
    print(f"Captured scene {idx}/{len(scenes)}: {s['id']}.png (exists: {os.path.exists(out_file)})")

# Build ffmpeg concat demuxer or filter script
# Each slide will display for its exact duration with an overlay banner
concat_txt = os.path.join(FRAMES_DIR, 'concat.txt')
with open(concat_txt, 'w', encoding='utf-8') as f:
    for s in scenes:
        frame_path = os.path.join(FRAMES_DIR, f"{s['id']}.png").replace('\\', '/')
        f.write(f"file '{frame_path}'\n")
        f.write(f"duration {s['duration']}\n")
    # Repeat last image once per ffmpeg concat spec
    f.write(f"file '{os.path.join(FRAMES_DIR, scenes[-1]['id'] + '.png').replace('\\', '/')}'\n")

print("2. Encoding video and multiplexing ElevenLabs voiceover...")

# Using ffmpeg concat demuxer with smooth scaling and audio mux
ffmpeg_cmd = [
    'ffmpeg',
    '-y',
    '-f', 'concat',
    '-safe', '0',
    '-i', concat_txt,
    '-i', AUDIO_PATH,
    '-vf', 'scale=1920:1080,fps=30,format=yuv420p',
    '-c:v', 'libx264',
    '-preset', 'fast',
    '-crf', '18',
    '-c:a', 'aac',
    '-b:a', '192k',
    '-shortest',
    OUTPUT_VIDEO
]

res = subprocess.run(ffmpeg_cmd, capture_output=True, text=True)
if res.returncode == 0:
    print(f"\nSUCCESS! Video generated at: {OUTPUT_VIDEO}")
    print(f"File size: {round(os.path.getsize(OUTPUT_VIDEO)/1024/1024, 2)} MB")
else:
    print("FFmpeg error:", res.stderr[-500:])

# Cleanup frames dir
shutil.rmtree(FRAMES_DIR, ignore_errors=True)
print("Finished!")
