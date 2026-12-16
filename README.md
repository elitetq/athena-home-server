# athena-home-server

Home server for a Raspberry Pi 5: web dashboard for PC wake, Gmail MCP status, network traffic with Pi-hole, SD card wear and power use.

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
- The sign-in steps are deliberately generic: a dark, foggy screen with only the owl and the fields (no heading or greeting), a generic tab title ("Sign in"), no Pi model and no lockdown banner, so a signed-out visitor can't tell what the site is for. The model is only fetched after sign-in. Until the back end serves the dashboard only after auth (issue 6), the page source still contains the whole dashboard, so this hides the purpose from the screen, not from view-source.
- The owl on the sign-in screen is drawn as vector pieces (three feathers per wing, the body, the eyes) traced from the logo. Its pupils follow the pointer and look away from a password field, and turn amber on the master-password step. Signing in, it flaps, takes off and lands on the header logo while the night fades off the dashboard. With reduced motion turned on, sign-in goes straight to the dashboard.
- Watchdog is the small eye bubble beside the name. Its colour and number show what needs a look, and clicking it grows it into the list. When you come back (after signing in, or returning to a tab left for 2 minutes) to something critical, it adds a second tiny bubble saying so. The unfamiliar sign-in alert is a sample; "Pi-hole is paused" and "Mail MCP is stopped" follow the switches.
- The Network card shows the last 24 hours: what is coming in, and what Pi-hole blocked, on one clock. Point at an hour (or focus the chart and use the arrow keys) to read both. The figures are sample data. Real blocked counts can come from Pi-hole's API; Pi-hole only sees name lookups, so the incoming rate has to come from the router (UPnP or SNMP).
- History shows power as stacked bars and temperatures as lines on one time axis, with six totals above. It fills the window without scrolling, and Table swaps the graph for the numbers. Pick Day, Week, Month or Year, step back and forth, drag on the chart to zoom, click a bar to open it, or drag the strip underneath, which holds two years. Ctrl+scroll zooms, Shift+scroll pans, and arrow keys, + and - work from the keyboard. The legend switches devices and temperatures on and off, Compare overlays the period before, and the price per kWh sets the cost. The readings are sample data.
- One button in the bottom right goes between the dashboard and History, and back from Settings.
- Pi-hole, Lockdown and Settings sit behind the arrow in the header and slide out to its left. While Lockdown is on the arrow turns amber with a lock on it.
- The device count next to Sign out opens the list of signed-in devices, where each other device can be signed out. The list is sample data (only this browser's name is real) and signing one out changes nothing yet; the back end (issue 6) has to keep and revoke real sessions. Lockdown locks these sign-out buttons and hides IP addresses.
- `frontend/assets/pi5-model.json`: the 3D Raspberry Pi model drawn in the background once signed in.
- `frontend/assets/logo/`: the Athena logo. `athena-logo.png` is the full-size original (2000x1300, white on transparent) and the page never loads it. The page uses `athena-mark-64/128/256/512.png` (the same mark cropped tight and scaled, 64 to 512 px wide; the header and login pick a size by screen density through `srcset`) and `icon-32.png` / `icon-180.png` (the mark on the dark background, for the tab and the iPhone home screen). To change the logo, replace the original and regenerate the smaller sizes from it.
- `frontend/vendor/preact.min.js`: Preact 10 (MIT), used to render the page.
