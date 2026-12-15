# athena-home-server

Home server for a Raspberry Pi 5: web dashboard for PC wake, Gmail MCP status, Pi-hole, SD card wear and power use.

## Layout

- `frontend/`: the dashboard page. All values are sample data until the back end exists.
- `backend/`: the API and auth (planned, language not decided). See `backend/README.md`.

## Run the front end

```
cd frontend
python3 -m http.server 8080
```

Then open `http://<pi-address>:8080` on your home network. This is for testing only: it has no login.

## Front end files

- `frontend/index.html`: the whole dashboard (login, lockdown, dashboard, settings, power history).
  Look: dark amethyst with one accent, serif headlines (Instrument Serif), Geist and Geist Mono, loaded from Google Fonts (system fonts are the fallback offline). The colour scheme (Amethyst, Aegis, Ember, Olive) is chosen in Settings.
- `frontend/assets/pi5-model.json`: the 3D Raspberry Pi model drawn in the background.
- `frontend/vendor/preact.min.js`: Preact 10 (MIT), used to render the page.
