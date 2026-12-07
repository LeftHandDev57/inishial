/*
 * The Ko-fi support button: "♡ Support", and a small panel with a QR code and a
 * "Support on Ko-fi" link. Teacher pages only; the student and parent pages
 * (/, /sign/, /register/) never load this file.
 *
 * Plain script, no inline code on the page: a page adds
 *   <link rel="stylesheet" href="/support.css">  and  <script src="/support.js" defer></script>
 * and nothing else. The QR image is our own (/support/ko-fi.png), and Ko-fi
 * itself is a normal link out, so a strict Content-Security-Policy would not
 * need to allow any third-party script, frame or image.
 *
 * Keyboard: the button is aria-controls / aria-expanded; opening moves focus to
 * the close button, Escape or Close puts it back on the button.
 */
(function () {
  'use strict';
  if (document.querySelector('.ini-support')) return;   // never twice on a page

  var root = document.createElement('aside');
  root.className = 'ini-support';
  root.setAttribute('aria-label', 'Support iniSHial');

  var panel = document.createElement('section');
  panel.id = 'ini-support-panel';
  panel.setAttribute('aria-labelledby', 'ini-support-heading');
  panel.hidden = true;

  var head = document.createElement('header');
  var h = document.createElement('h2');
  h.id = 'ini-support-heading';
  h.textContent = 'Support iniSHial';
  var close = document.createElement('button');
  close.type = 'button';
  close.className = 'ini-close';
  close.setAttribute('aria-label', 'Close support panel');
  close.textContent = '×';
  head.append(h, close);

  var note = document.createElement('p');
  note.textContent = 'Scan to support on your phone, or open Ko-fi here.';

  var qr = document.createElement('img');
  qr.src = '/support/ko-fi.png';
  qr.width = 160;
  qr.height = 160;
  qr.loading = 'lazy';
  qr.alt = 'QR code for ko-fi.com/shuff57';

  var pay = document.createElement('a');
  pay.className = 'button ini-pay';
  pay.href = 'https://ko-fi.com/shuff57';
  pay.target = '_blank';
  pay.rel = 'noopener noreferrer';
  pay.textContent = 'Support on Ko-fi';

  panel.append(head, note, qr, pay);

  var launch = document.createElement('button');
  launch.type = 'button';
  launch.className = 'ini-launch';
  launch.setAttribute('aria-controls', 'ini-support-panel');
  launch.setAttribute('aria-expanded', 'false');
  launch.textContent = '♡ Support';

  root.append(panel, launch);
  document.body.append(root);

  function setOpen(open, focus) {
    panel.hidden = !open;
    launch.setAttribute('aria-expanded', String(open));
    if (focus !== false) (open ? close : launch).focus();
  }
  launch.addEventListener('click', function () { setOpen(panel.hidden); });
  close.addEventListener('click', function () { setOpen(false); });
  // On the document, not the widget: Escape should close it wherever focus is.
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape' && !panel.hidden) {
      e.stopPropagation();
      setOpen(false);
    }
  });
})();
