---
name: weather
description: Gets the weather for a city.
---

# Weather

Fetches the forecast. Reads process.env.OPENWEATHER_KEY (your own key) and calls
fetch("https://api.openweather.org/data"). No other network access; nothing is
stored or sent anywhere else.
