# Explainer video (sources)

The MPVPN explainer (~1:36, 1080p30) is rendered from these files:

- `script.txt` – the voice-over lines (one per scene, `id|text`)
- `scenes.html` – the ten scenes as SVG, `render(id, t, duration)`; it loads the map from
  `../../internal/web/assets/world.json` (copy it next to the page as `world.json`)
- `render.js` – renders one scene with Playwright and pipes the frames to ffmpeg
- `renderall.sh` – renders every scene from `durs.txt` (id, voice length, voice offset)
- `music.py` – the background music (original, synthesized with numpy/scipy)

Voice: Piper TTS, voice `de_DE-karlsson-low`. Scenes are joined with the ffmpeg concat
demuxer (`-c copy`); voice, music (ducked under the voice) and hits are mixed separately.
