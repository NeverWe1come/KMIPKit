// Draws the ```mermaid blocks of the pages with Mermaid (mermaid.min.js,
// loaded before this file), in the colours of the theme the reader chose.
// mdBook renders such a block as <pre><code class="language-mermaid">; it
// is replaced by an element Mermaid draws into.
(() => {
    const dark = ['coal', 'navy', 'ayu'];
    const html = document.documentElement;
    const isDark = () => dark.some((theme) => html.classList.contains(theme));

    const blocks = [];
    for (const code of document.querySelectorAll('code.language-mermaid')) {
        const pre = code.parentElement;
        const diagram = document.createElement('pre');
        diagram.className = 'mermaid';
        diagram.textContent = code.textContent;
        pre.replaceWith(diagram);
        blocks.push({ diagram, source: code.textContent });
    }
    if (blocks.length === 0) {
        return;
    }

    let drawnDark = isDark();
    const draw = () => {
        for (const { diagram, source } of blocks) {
            diagram.removeAttribute('data-processed');
            diagram.textContent = source;
        }
        mermaid.initialize({ startOnLoad: false, theme: drawnDark ? 'dark' : 'default' });
        mermaid.run({ nodes: blocks.map((block) => block.diagram) });
    };
    draw();

    // mdBook changes the theme by changing the classes of <html>.
    new MutationObserver(() => {
        if (isDark() !== drawnDark) {
            drawnDark = isDark();
            draw();
        }
    }).observe(html, { attributes: true, attributeFilter: ['class'] });
})();
