/* PiiScrub offline cache. Registered only for HTTP or HTTPS origins. */
'use strict';

const CACHE_PREFIX = 'piiscrub-frontier26-';
const CACHE_NAME = `${CACHE_PREFIX}v8`;
const CORE_ASSETS = [
  './index.html',
  './styles.css',
  './src/pii_engine.js',
  './src/app.js',
  './manifest.webmanifest',
  './favicon.svg'
];
const PRECACHE_REQUESTS = CORE_ASSETS.map((url) => new Request(url, { cache: 'reload' }));

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then((cache) => cache.addAll(PRECACHE_REQUESTS))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((names) => Promise.all(names
        .filter((name) => name.startsWith(CACHE_PREFIX) && name !== CACHE_NAME)
        .map((name) => caches.delete(name))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  if (event.request.method !== 'GET') return;
  const url = new URL(event.request.url);
  if (url.origin !== self.location.origin) return;

  event.respondWith(
    caches.match(event.request).then((cached) => {
      const network = fetch(event.request).then((response) => {
        if (response && response.ok) {
          const copy = response.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(event.request, copy));
        }
        return response;
      }).catch(() => {
        if (cached) return cached;
        if (event.request.mode === 'navigate') return caches.match('./index.html');
        return undefined;
      });
      return cached || network;
    })
  );
});
