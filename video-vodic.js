'use strict';
const trigger = document.getElementById('load-video');
const player = document.getElementById('video-player');
if (trigger && player) {
  trigger.hidden = false;
  trigger.addEventListener('click', () => {
    const video = document.createElement('iframe');
    video.title = 'Toške Programer: Bezbednost WordPress ažuriranja';
    video.src = 'https://www.youtube-nocookie.com/embed/pywhupOvkkA';
    video.referrerPolicy = 'strict-origin-when-cross-origin';
    video.allowFullscreen = true;
    player.replaceChildren(video);
    video.focus();
  }, {once: true});
}
