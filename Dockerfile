FROM nginx:stable-alpine
COPY index.html /usr/share/nginx/html/index.html
HEALTHCHECK --interval=5s --timeout=3s --start-period=5s --retries=3 CMD wget -qO- http://127.0.0.1/ | grep -q 'Patitas Mojadas' || exit 1