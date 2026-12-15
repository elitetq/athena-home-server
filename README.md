# athena-home-server

Web dashboard for a Raspberry Pi 5 home server: PC wake, Gmail MCP status, Pi-hole, SD card wear and power use.

Front end only for now. Every value is sample data until a back end is added.

## Run it

Serve the folder with any static server, then open the page.

```
python3 -m http.server 8080
```

Then go to `http://<pi-address>:8080`.

## Files

- `index.html`: the whole dashboard (login, lockdown, dashboard, settings, power history).
- `assets/pi5-model.json`: the 3D Raspberry Pi model drawn in the background.
- `vendor/preact.min.js`: Preact 10 (MIT), used to render the page.
