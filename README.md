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

- `frontend/index.html`: the whole dashboard (login, lockdown, dashboard, settings, history).
  Look: dark amethyst with one accent and one typeface, Geist, loaded from Google Fonts (system fonts are the fallback offline). The colour scheme (Amethyst, Aegis, Ember, Olive) is chosen in Settings.
  History is a line graph over Day, Week, Month or Year. Power (Total, Desktop PC, Raspberry Pi) and thermals (Pi CPU, PC CPU, PC GPU) are each a toggle, and the choice is remembered in the browser. The numbers are placeholders until the Pi reports real readings.
- The sign-in steps are deliberately generic: a plain purple glass card, a generic tab title ("Sign in"), no Pi model and no lockdown banner, so a signed-out visitor can't tell what the site is for. The model is only fetched after sign-in. Until the back end serves the dashboard only after auth (issue 6), the page source still contains the whole dashboard, so this hides the purpose from the screen, not from view-source.
- `frontend/assets/pi5-model.json`: the 3D Raspberry Pi model drawn in the background once signed in.
- `frontend/vendor/preact.min.js`: Preact 10 (MIT), used to render the page.
