/**
 * socket.js — Singleton Socket.IO client with typed event subscriptions.
 * Components call subscribe() to get live push updates instead of polling.
 */
import { io } from 'socket.io-client';

let _socket = null;

export function getSocket() {
  if (!_socket) {
    _socket = io('/', {
      withCredentials: true,
      transports: ['websocket', 'polling'],
      reconnectionDelay: 1000,
      reconnectionDelayMax: 5000,
    });

    _socket.on('connect', () => console.info('[socket] connected'));
    _socket.on('disconnect', (reason) => console.warn('[socket] disconnected:', reason));
    _socket.on('connect_error', (err) => console.error('[socket] error:', err.message));

    // Authenticate socket session
    _socket.emit('subscribe', { channel: 'all' });
  }
  return _socket;
}

/**
 * Subscribe to a server-push event.
 * Returns an unsubscribe function — call it in useEffect cleanup.
 *
 * @param {string}   event    - Socket event name ('loot_update', 'host_update', 'job_update')
 * @param {Function} callback - Called with the event payload
 * @returns {Function} unsubscribe
 */
export function subscribe(event, callback) {
  const socket = getSocket();
  socket.on(event, callback);
  return () => socket.off(event, callback);
}
