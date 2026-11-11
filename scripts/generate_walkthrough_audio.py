import os
import sys
import re
import urllib.request
import json

SCRIPT_PATH = 'docs/WALKTHROUGH_SCRIPT_2MIN.md'
VOICE_ID = 'bFzBxLAM2LzZ1gVNUpRU' # Dami's cloned voice
OUTPUT_AUDIO = 'docs/pegbit_witness_2min_walkthrough.mp3'

api_key = os.environ.get('ELEVENLABS_API_KEY') or os.environ.get('XI_API_KEY')

if not api_key:
    # check .env.local
    if os.path.exists('.env.local'):
        with open('.env.local', 'r') as f:
            for line in f:
                if 'ELEVEN' in line:
                    parts = line.strip().split('=', 1)
                    if len(parts) == 2:
                        api_key = parts[1].strip().strip('"').strip("'")
                        break

if not api_key:
    print("ERROR: ELEVENLABS_API_KEY not found in environment or .env.local")
    sys.exit(1)

with open(SCRIPT_PATH, 'r', encoding='utf-8') as f:
    text = f.read()

# Extract all quotes
quotes = re.findall(r'"([^"]+)"', text)
narration = ' '.join(quotes)

print(f"Generating ElevenLabs audio for Voice ID: {VOICE_ID}...")
print(f"Total words: {len(narration.split())}")

url = f"https://api.elevenlabs.io/v1/text-to-speech/{VOICE_ID}"

headers = {
    "Accept": "audio/mpeg",
    "Content-Type": "application/json",
    "xi-api-key": api_key
}

payload = {
    "text": narration,
    "model_id": "eleven_multilingual_v2",
    "voice_settings": {
        "stability": 0.5,
        "similarity_boost": 0.85,
        "style": 0.0,
        "use_speaker_boost": True
    }
}

req = urllib.request.Request(url, data=json.dumps(payload).encode('utf-8'), headers=headers, method='POST')

try:
    with urllib.request.urlopen(req) as resp:
        audio_data = resp.read()
        with open(OUTPUT_AUDIO, 'wb') as f_out:
            f_out.write(audio_data)
        print(f"SUCCESS! Audio written to {OUTPUT_AUDIO} ({len(audio_data)} bytes)")
except urllib.error.HTTPError as e:
    err_body = e.read().decode('utf-8', errors='ignore')
    print(f"HTTP Error {e.code}: {err_body}")
    sys.exit(1)
except Exception as e:
    print(f"Error: {e}")
    sys.exit(1)
