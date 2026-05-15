const input = document.getElementById('json-input');
        const highlight = document.getElementById('json-highlight');

        function updateHighlight() {
            highlight.innerHTML = input.value
                .replace(/"(.*?)"\s*:/g, '<span class="key">"$1"</span>:')
                .replace(/:\s*"(.*?)"/g, ': <span class="string">"$1"</span>')
                .replace(/(iam|ec2|lambda|sts|glue|cloudformation|datapipeline|dynamodb):[a-zA-Z]*/g, '<span class="action">$&</span>') + "\n";
            highlight.scrollTop = input.scrollTop;
            highlight.scrollLeft = input.scrollLeft;
        }

        input.oninput = updateHighlight;
        input.onscroll = updateHighlight;

        document.getElementById('clearBtn').onclick = () => {
            input.value = ""; updateHighlight();
            document.getElementById('results').style.display = 'none';
        };

        function applyLanguage(lang) {
            localStorage.setItem('pref-lang', lang);
            document.body.classList.toggle('lang-en', lang === 'en');
            document.getElementById('opt-en').classList.toggle('active', lang === 'en');
            document.getElementById('opt-fr').classList.toggle('active', lang === 'fr');
            const t = TRANSLATIONS[lang];
            document.querySelectorAll('[data-key]').forEach(el => { if (t[el.getAttribute('data-key')]) el.innerHTML = t[el.getAttribute('data-key')]; });
            document.getElementById('info-desc-content').innerHTML = t.info_desc;
            if (document.getElementById('results').style.display === 'block') runAnalysis();
        }

        function applyTheme(theme) {
            const isLight = (theme === 'light');
            document.body.classList.toggle('light', isLight);
            document.documentElement.classList.toggle('light', isLight);
            localStorage.setItem('pref-theme', theme);
            const d = isLight ? "M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" : "M12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42M12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10z";
            document.getElementById('theme-path').setAttribute('d', d);
            initCanvas();
        }

        document.getElementById('lang-selector').onclick = () => applyLanguage(document.body.classList.contains('lang-en') ? 'fr' : 'en');
        document.getElementById('theme-toggle').onclick = () => applyTheme(document.body.classList.contains('light') ? 'dark' : 'light');

        function runAnalysis() {
            const jsonText = input.value.trim();
            if (!jsonText) return;
            try {
                const policy = JSON.parse(jsonText);
                const list = document.getElementById('findings-list');
                const lang = document.body.classList.contains('lang-en') ? 'en' : 'fr';
                list.innerHTML = ''; let score = 0;
                const stmts = Array.isArray(policy.Statement) ? policy.Statement : [policy.Statement];
                let allowed = [];
                stmts.forEach(s => { if(s.Effect === 'Allow') { allowed = allowed.concat(Array.isArray(s.Action) ? s.Action : [s.Action]); } });

                RULES.forEach(rule => {
                    const match = rule.actions.every(req => allowed.some(a => a === '*' || a === 'iam:*' || a === req || (a.endsWith('*') && req.startsWith(a.slice(0, -1)))));
                    if(match) {
                        score++;
                        list.innerHTML += `
                            <div class="finding-card">
                                <span class="finding-id">AWS-RULE-${rule.id}</span>
                                <div class="finding-name">${rule.name}</div>
                                <div class="block block-red"><span class="block-label" style="color:#ffb86c">${TRANSLATIONS[lang].path_label}</span><p class="block-text">${rule.path[lang]}</p></div>
                                <div class="block block-blue"><span class="block-label" style="color:#50fa7b">${TRANSLATIONS[lang].rec_label}</span><p class="block-text">${rule.rec[lang]}</p></div>
                            </div>`;
                    }
                });
                document.getElementById('score-val').innerText = score;
                document.getElementById('score-val').style.color = score > 0 ? "var(--vuln)" : "var(--safe)";
                document.getElementById('results').style.display = 'block';
                window.scrollTo({ top: document.getElementById('results').offsetTop - 20, behavior: 'smooth' });
            } catch(e) { alert("Format JSON invalide"); }
        }

        document.getElementById('analyzeBtn').onclick = runAnalysis;

        const canvas = document.getElementById('bg-canvas'); const ctx = canvas.getContext('2d'); let pArr = [];
        function initCanvas() {
            canvas.width = window.innerWidth; canvas.height = window.innerHeight; pArr = [];
            const color = document.body.classList.contains('light') ? '124, 58, 237' : '168, 85, 247';
            for(let i=0; i<800; i++) pArr.push({x:Math.random()*canvas.width, y:Math.random()*canvas.height, sx:(Math.random()-0.5)*0.2, sy:(Math.random()-0.5)*0.2, size:Math.random()*1.5+0.2, c:`rgba(${color},${Math.random()*0.4+0.1})`});
        }
        function animate() {
            ctx.clearRect(0,0,canvas.width,canvas.height);
            pArr.forEach(p => { p.x+=p.sx; p.y+=p.sy; if(p.x>canvas.width) p.x=0; if(p.x<0) p.x=canvas.width; if(p.y>canvas.height) p.y=0; if(p.y<0) p.y=canvas.height; ctx.fillStyle=p.c; ctx.beginPath(); ctx.arc(p.x,p.y,p.size,0,Math.PI*2); ctx.fill(); });
            requestAnimationFrame(animate);
        }
        window.onresize = initCanvas;
        window.onload = () => {
            input.value = DEFAULT_POLICY; updateHighlight();
            applyLanguage(localStorage.getItem('pref-lang') || 'fr');
            applyTheme(localStorage.getItem('pref-theme') || 'dark');
            animate();
        };