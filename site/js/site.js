// Everything interactive on the page. The page works without it: the demo
// stays a picture, the video still plays, the commands can still be selected.
// It makes no network requests of its own; the demo frame loads app/ from
// this site.
(() => {
  'use strict';
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;

  /* ---------- the page's language ----------
     Each language has its own page (es/, pt-br/, fr/, de/: the same page, made by
     scripts/sitei18n). The words this script writes are here, per language. */
  const ROOT = document.documentElement.dataset.root || '';
  const LANG = document.documentElement.lang || 'en';
  const WORDS = {
    en: {
      copied: 'Copied', selectIt: 'Select it', copy: 'Copy',
      frameTitle: 'ABA app demo (simulation, made-up data)',
      noStart: "The live demo didn't start in this browser. The picture above is what it looks like.",
      watching: 'Watching…', watch: 'Watch a stealer get caught', again: 'Watch it again',
      sayCatching: 'A program called NitroGen-Free.exe is going through the files.',
      sayCaught: 'Frozen. NitroGen-Free.exe opened the Discord login bait and ABA froze it 0.12 seconds later. Kill it is on the screen.',
      sayKilled: 'Killed. The evidence is saved.',
      saveData: 'Press the button to load the live demo (about 300 KB).',
      calmAlt: "The ABA app's map of baits, all armed (green).",
      frozenAt: 'Frozen 0.12 s after it opened the Discord login bait.',
      kill: 'Kill it', killing: 'Killing…', frozen: 'Frozen.', killed: 'Killed.',
      started: 'NitroGen-Free.exe just started. It’s going through your files…',
      killedSay: 'Killed. Your baits are armed again.', mb: ' (1 MB)',
    },
    es: {
      copied: 'Copiado', selectIt: 'Selecciónalo', copy: 'Copiar',
      frameTitle: 'Demo de la app ABA (simulación, datos inventados)',
      noStart: 'La demo en vivo no arrancó en este navegador. La imagen de arriba muestra cómo se ve.',
      watching: 'Mirando…', watch: 'Ver cómo atrapa a un ladrón de datos', again: 'Verlo otra vez',
      sayCatching: 'Un programa llamado NitroGen-Free.exe está revisando los archivos.',
      sayCaught: 'Congelado. NitroGen-Free.exe abrió el cebo de inicio de sesión de Discord y ABA lo congeló 0,12 segundos después. En pantalla aparece Finalizarlo.',
      sayKilled: 'Finalizado. Las pruebas quedan guardadas.',
      saveData: 'Pulsa el botón para cargar la demo en vivo (unos 300 KB).',
      calmAlt: 'El mapa de cebos de la app ABA, todos armados (en verde).',
      frozenAt: 'Congelado 0,12 s después de abrir el cebo de inicio de sesión de Discord.',
      kill: 'Finalizarlo', killing: 'Finalizando…', frozen: 'Congelado.', killed: 'Finalizado.',
      started: 'NitroGen-Free.exe acaba de arrancar. Está revisando tus archivos…',
      killedSay: 'Finalizado. Tus cebos vuelven a estar armados.', mb: ' (1 MB)',
    },
    'pt-BR': {
      copied: 'Copiado', selectIt: 'Selecione', copy: 'Copiar',
      frameTitle: 'Demonstração do app ABA (simulação, dados inventados)',
      noStart: 'A demonstração ao vivo não abriu neste navegador. A imagem acima mostra como ela é.',
      watching: 'Assistindo…', watch: 'Ver um ladrão de dados ser pego', again: 'Ver de novo',
      sayCatching: 'Um programa chamado NitroGen-Free.exe está vasculhando os arquivos.',
      sayCaught: 'Congelado. O NitroGen-Free.exe abriu a isca de login do Discord e o ABA o congelou 0,12 segundo depois. Encerrar está na tela.',
      sayKilled: 'Encerrado. As evidências estão salvas.',
      saveData: 'Toque no botão para carregar a demonstração ao vivo (cerca de 300 KB).',
      calmAlt: 'O mapa de iscas do app ABA, todas armadas (em verde).',
      frozenAt: 'Congelado 0,12 s depois de abrir a isca de login do Discord.',
      kill: 'Encerrar', killing: 'Encerrando…', frozen: 'Congelado.', killed: 'Encerrado.',
      started: 'O NitroGen-Free.exe acabou de começar. Ele está vasculhando seus arquivos…',
      killedSay: 'Encerrado. Suas iscas estão armadas de novo.', mb: ' (1 MB)',
    },
    fr: {
      copied: 'Copié', selectIt: 'Sélectionnez-le', copy: 'Copier',
      frameTitle: 'Démo de l’app ABA (simulation, données inventées)',
      noStart: 'La démo en direct n’a pas démarré dans ce navigateur. L’image ci-dessus montre à quoi elle ressemble.',
      watching: 'En cours…', watch: 'Voir un voleur de données se faire prendre', again: 'Revoir',
      sayCatching: 'Un programme nommé NitroGen-Free.exe fouille les fichiers.',
      sayCaught: 'Gelé. NitroGen-Free.exe a ouvert l’appât de connexion Discord et ABA l’a gelé 0,12\u00a0seconde plus tard. Le bouton L’arrêter est à l’écran.',
      sayKilled: 'Arrêté. Les preuves sont enregistrées.',
      saveData: 'Appuyez sur le bouton pour charger la démo en direct (environ 300\u00a0Ko).',
      calmAlt: 'La carte des appâts de l’app ABA, tous armés (en vert).',
      frozenAt: 'Gelé 0,12\u00a0s après avoir ouvert l’appât de connexion Discord.',
      kill: 'L’arrêter', killing: 'Arrêt…', frozen: 'Gelé.', killed: 'Arrêté.',
      started: 'NitroGen-Free.exe vient de démarrer. Il fouille vos fichiers…',
      killedSay: 'Arrêté. Vos appâts sont de nouveau armés.', mb: ' (1\u00a0Mo)',
    },
    de: {
      copied: 'Kopiert', selectIt: 'Markieren', copy: 'Kopieren',
      frameTitle: 'Demo der ABA-App (Simulation, erfundene Daten)',
      noStart: 'Die Live-Demo ist in diesem Browser nicht gestartet. Das Bild oben zeigt, wie sie aussieht.',
      watching: 'Läuft …', watch: 'Zusehen, wie ein Datendieb erwischt wird', again: 'Noch einmal ansehen',
      sayCatching: 'Ein Programm namens NitroGen-Free.exe durchsucht die Dateien.',
      sayCaught: 'Eingefroren. NitroGen-Free.exe hat den Köder „Discord-Anmeldung“ geöffnet, und ABA hat es 0,12 Sekunden später eingefroren. Beenden steht auf dem Bildschirm.',
      sayKilled: 'Beendet. Die Beweise sind gespeichert.',
      saveData: 'Drücken Sie den Knopf, um die Live-Demo zu laden (etwa 300 KB).',
      calmAlt: 'Die Köderkarte der ABA-App, alle scharf (grün).',
      frozenAt: '0,12 s nach dem Öffnen des Köders „Discord-Anmeldung“ eingefroren.',
      kill: 'Beenden', killing: 'Wird beendet …', frozen: 'Eingefroren.', killed: 'Beendet.',
      started: 'NitroGen-Free.exe ist gerade gestartet. Es durchsucht Ihre Dateien …',
      killedSay: 'Beendet. Ihre Köder sind wieder scharf.', mb: ' (1 MB)',
    },
  };
  const W = WORDS[LANG] || WORDS.en;

  /* ---------- the language menu: Escape or a click elsewhere closes it ---------- */
  const menu = $('[data-lang-menu]');
  if (menu) {
    document.addEventListener('click', e => { if (menu.open && !menu.contains(e.target)) menu.open = false; });
    menu.addEventListener('keydown', e => { if (e.key === 'Escape' && menu.open) { menu.open = false; $('summary', menu).focus(); } });
  }

  /* ---------- "This page is also in …" ----------
     On the English page only, for a browser that prefers a language the site
     has (before English). Closed once, it stays closed. */
  const HINT = {
    es: ['Esta página también está en español.', 'Leer en español', 'es/', 'Cerrar'],
    'pt-BR': ['Esta página também está em português.', 'Ler em português', 'pt-br/', 'Fechar'],
    fr: ['Cette page existe aussi en français.', 'Lire en français', 'fr/', 'Fermer'],
    de: ['Diese Seite gibt es auch auf Deutsch.', 'Auf Deutsch lesen', 'de/', 'Schließen'],
  };
  if (LANG === 'en') {
    let want = null;
    for (const l of navigator.languages || [navigator.language || '']) {
      const x = String(l).toLowerCase();
      if (x.startsWith('en')) break;
      want = x.startsWith('pt') ? 'pt-BR' : HINT[x.slice(0, 2)] ? x.slice(0, 2) : null;
      if (want) break;
    }
    let closed = false; try { closed = localStorage.getItem('aba.langHint') === 'closed'; } catch {}
    if (want && !closed) {
      const [text, go, href, close] = HINT[want];
      const bar = document.createElement('div'); bar.className = 'lang-hint'; bar.lang = want;
      const wrap = document.createElement('div'); wrap.className = 'wrap';
      const p = document.createElement('p'); p.textContent = text + ' ';
      const a = document.createElement('a'); a.href = href; a.hreflang = want; a.textContent = go; p.append(a);
      const x = document.createElement('button'); x.type = 'button'; x.setAttribute('aria-label', close); x.textContent = '×';
      x.addEventListener('click', () => { bar.remove(); try { localStorage.setItem('aba.langHint', 'closed'); } catch {} });
      wrap.append(p, x); bar.append(wrap);
      const top = $('header.top'); if (top) top.after(bar);
    }
  }

  /* ---------- copy buttons ---------- */
  for (const b of $$('[data-copy]')) {
    const code = document.getElementById(b.dataset.copy);
    if (!code || !navigator.clipboard) continue;
    b.hidden = false;
    b.addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(code.textContent); b.textContent = W.copied; }
      catch { b.textContent = W.selectIt; }
      setTimeout(() => { b.textContent = W.copy; }, 1800);
    });
  }

  /* ---------- the visitor's own system ---------- */
  const ua = navigator.userAgent, plat = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || '';
  const os = /Android|iPhone|iPad|iPod/i.test(ua) || (/Mac/i.test(plat) && navigator.maxTouchPoints > 1) ? 'mobile'
    : /Win/i.test(plat) ? 'windows' : /Mac/i.test(plat) ? 'mac' : /Linux|X11/i.test(plat) ? 'linux' : 'other';
  const card = $(`[data-os="${os}"]`);
  if (card) { const t = $('.tag-you', card); if (t) t.hidden = false; }

  /* ---------- the real video's poster, only when it's near ---------- */
  const video = $('video[data-poster]');
  if (video) {
    const show = () => { video.poster = video.dataset.poster; };
    if ('IntersectionObserver' in window) {
      const io = new IntersectionObserver(es => { if (es.some(e => e.isIntersecting)) { show(); io.disconnect(); } }, { rootMargin: '600px 0px' });
      io.observe(video);
    } else show();
  }

  /* ---------- the three steps come in once ---------- */
  const steps = $('.steps');
  if (steps && 'IntersectionObserver' in window) {
    const io = new IntersectionObserver(es => { if (es.some(e => e.isIntersecting)) { steps.classList.add('seen'); io.disconnect(); } }, { threshold: .35 });
    io.observe(steps);
  } else if (steps) steps.classList.add('seen');

  /* ---------- the demo ----------
     One made-up catch, two ways. Wide screens: app/, the real app's page on
     made-up data, in a frame. Narrow screens: the same catch recorded from it,
     with the verdict written out at phone size. CSS shows one of the two. */
  const save = navigator.connection && navigator.connection.saveData;
  desk($('[data-demo]'));
  phone($('[data-dp]'));

  function desk(stage) {
    if (!stage) return;
    const holder = $('[data-demo-frame]', stage), run = $('[data-demo-run]', stage), label = $('[data-demo-label]', stage);
    const say = $('[data-demo-say]', stage), note = $('[data-demo-note]', stage);
    const FW = 1440; // the app's width in the frame
    let frame = null, ready = null, visible = false, state = 'idle', timer = 0;

    const scale = () => holder.clientWidth / FW;
    const fit = () => { if (frame) frame.style.transform = `scale(${scale()})`; };
    const win = () => frame && frame.contentWindow;
    const aba = () => { try { return win() && win().__aba; } catch { return null; } };

    function load() {
      if (ready) return ready;
      // Draw only as many pixels as are really on the screen.
      const pr = Math.max(.5, Math.min(2, Math.round(scale() * (devicePixelRatio || 1) * 100) / 100));
      frame = document.createElement('iframe');
      frame.title = W.frameTitle;
      // (the site's language, and dark like the site)
      frame.src = ROOT + 'app/?home=protected&theme=dark&lang=' + encodeURIComponent(LANG) + '&pr=' + pr;
      fit(); holder.append(frame);
      ready = new Promise(resolve => {
        const t0 = Date.now();
        const check = () => {
          if (win() && win().__abaReady) return resolve(true);
          if (Date.now() - t0 > 20000) return resolve(false);
          setTimeout(check, 150);
        };
        frame.addEventListener('load', check, { once: true });
      }).then(ok => {
        if (!ok) { note.textContent = W.noStart; frame.remove(); frame = null; return false; }
        stage.classList.add('live'); awake(); watch();
        return true;
      });
      return ready;
    }
    // A frame never has focus, so the app would stop moving: keep it awake while it's on screen.
    function awake() { const a = aba(); if (a && a.scene && a.scene()) a.scene().setKeepAwake(visible && !document.hidden); }

    // Follow the app: is the stealer crawling, frozen, killed?
    function watch() {
      clearInterval(timer);
      timer = setInterval(() => {
        const a = aba(); if (!a) return;
        let now = state;
        const sc = a.scene && a.scene(), screen = a.S.screen, al = a.S.alert;
        if (sc && sc.catching) now = 'catching';
        else if ((screen === 'caught' || screen === 'report') && al && al.outcome === 'killed') now = 'killed';
        else if ((screen === 'caught' || screen === 'report') && al) now = 'caught';
        if (now === state) return; state = now;
        run.disabled = now === 'catching';
        label.textContent = now === 'catching' ? W.watching : now === 'idle' ? W.watch : W.again;
        say.textContent = { catching: W.sayCatching, caught: W.sayCaught, killed: W.sayKilled }[now] || '';
      }, 200);
    }
    function play() { const a = aba(), w = win(); if (a && w.__demoCatch) a.present(w.__demoCatch()); }
    function again() { // a fresh app, then the catch
      clearInterval(timer); stage.classList.remove('live');
      if (frame) frame.remove(); frame = null; ready = null; state = 'idle';
      return load().then(ok => { if (ok) setTimeout(play, 600); });
    }

    run.hidden = false;
    run.addEventListener('click', async () => {
      if (state === 'catching') return;
      run.disabled = true;
      if (state !== 'idle') return again();
      if (await load()) play(); else run.disabled = false;
    });
    if ('ResizeObserver' in window) new ResizeObserver(fit).observe(holder); else addEventListener('resize', fit);
    document.addEventListener('visibilitychange', awake);
    // Load it when it comes near the screen (only on screens wide enough to show it), unless the visitor saves data.
    if ('IntersectionObserver' in window) {
      new IntersectionObserver(es => {
        for (const e of es) { visible = e.isIntersecting; if (visible && !save) load(); awake(); }
      }, { rootMargin: '300px 0px' }).observe(stage);
    }
    if (save) note.textContent = W.saveData;
  }

  function phone(dp) {
    if (!dp) return;
    const still = $('.dp-still', dp), video = $('[data-dp-video]', dp), status = $('[data-dp-status]', dp);
    const run = $('[data-dp-run]', dp), label = $('[data-dp-label]', dp), card = $('[data-dp-card]', dp), head = $('[data-dp-h]', dp);
    const kill = $('[data-dp-kill]', dp), killLabel = $('[data-dp-kill-label]', dp), result = $('[data-dp-result]', dp), report = $('.dp-report', dp);
    const FREEZE = 3.42, REVEAL = 4.3; // seconds into media/catch.mp4: the ice shuts; the camera has settled
    let state = 'idle', raf = 0;

    still.src = still.dataset.srcJs; // before it plays: the calm web
    still.alt = W.calmAlt;
    card.classList.add('wait'); run.hidden = false;

    const say = (text, tone = '') => { status.textContent = text; status.className = 'dp-status' + (tone ? ' ' + tone : ''); };
    function frozen() {
      state = 'caught';
      say(W.frozenAt, 'ice');
    }
    function reveal() {
      card.classList.remove('wait'); kill.hidden = false; kill.disabled = false; killLabel.textContent = W.kill;
      run.disabled = false; label.textContent = W.again;
    }
    function reset() {
      cancelAnimationFrame(raf); video.pause(); video.classList.remove('on');
      still.src = still.dataset.srcJs; card.classList.add('wait'); head.textContent = W.frozen; head.classList.remove('killed');
      result.hidden = true; kill.hidden = true; report.open = false; say('');
    }
    async function play() {
      reset(); state = 'catching'; run.disabled = true; label.textContent = W.watching;
      if (reduced) { still.src = ROOT + 'media/catch-frozen.webp'; frozen(); reveal(); return; }
      video.src = ROOT + 'media/catch.mp4';
      try { await video.play(); } catch { still.src = ROOT + 'media/catch-frozen.webp'; frozen(); reveal(); return; }
      video.classList.add('on');
      let saidStart = false, saidFrozen = false;
      const tick = () => {
        const t = video.currentTime;
        if (!saidStart && t > .8) { saidStart = true; say(W.started, 'bad'); }
        if (!saidFrozen && t > FREEZE) { saidFrozen = true; frozen(); }
        if (t > REVEAL || video.ended) { reveal(); return; }
        raf = requestAnimationFrame(tick);
      };
      raf = requestAnimationFrame(tick);
    }
    run.addEventListener('click', play);
    kill.addEventListener('click', async () => {
      if (state !== 'caught') return;
      state = 'killing'; kill.disabled = true; killLabel.textContent = W.killing;
      await new Promise(r => setTimeout(r, 1100));
      head.textContent = W.killed; head.classList.add('killed');
      kill.hidden = true; result.hidden = false; state = 'killed';
      say(W.killedSay);
      if (reduced) { still.src = ROOT + 'media/catch-killed.webp'; video.classList.remove('on'); return; }
      still.src = ROOT + 'media/catch-frozen.webp'; // (under the video while the next clip loads)
      video.src = ROOT + 'media/kill.mp4';
      try { await video.play(); video.classList.add('on'); } catch { still.src = ROOT + 'media/catch-killed.webp'; video.classList.remove('on'); }
    });
    if (save) label.textContent += W.mb;
  }
})();
