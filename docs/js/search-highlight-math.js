/*
 * Opening a page from a search result adds `?highlight=<terms>`, and the
 * searcher wraps every match in a <mark> element, also inside TeX that
 * MathJax has not typeset yet. MathJax cannot read a formula split across
 * elements, so the formula stays raw. This script unwraps the marks that
 * fall inside TeX delimiters and asks MathJax to typeset the block again.
 */
(function () {
    "use strict";

    if (!/[?&]highlight=/.test(window.location.search)) {
        return;
    }

    var MATH = /\\\([\s\S]*?\\\)|\\\[[\s\S]*?\\\]|\$\$[\s\S]*?\$\$/g;
    var BLOCK = "p, li, td, th, h1, h2, h3, h4, h5, h6, dd, dt, blockquote, main";

    function skipped(node) {
        for (var el = node.parentElement; el; el = el.parentElement) {
            var tag = el.tagName;
            if (tag === "SCRIPT" || tag === "STYLE") {
                return true;
            }
            var cls = typeof el.className === "string" ? el.className : "";
            if (/(^|\s)(MathJax|mjx-)/.test(cls) || tag.indexOf("MJX-") === 0) {
                return true;
            }
        }
        return false;
    }

    function textNodes(root) {
        var walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, null);
        var nodes = [];
        var node;
        while ((node = walker.nextNode())) {
            if (!skipped(node)) {
                nodes.push(node);
            }
        }
        return nodes;
    }

    function fixBlock(block) {
        var nodes = textNodes(block);
        var text = "";
        var starts = [];
        for (var i = 0; i < nodes.length; i++) {
            starts.push(text.length);
            text += nodes[i].nodeValue;
        }
        var ranges = [];
        var m;
        MATH.lastIndex = 0;
        while ((m = MATH.exec(text))) {
            ranges.push([m.index, m.index + m[0].length]);
        }
        if (ranges.length === 0) {
            return false;
        }
        var changed = false;
        var marks = block.querySelectorAll("mark");
        for (var k = 0; k < marks.length; k++) {
            var mark = marks[k];
            var first = textNodes(mark)[0];
            var idx = first ? nodes.indexOf(first) : -1;
            if (idx < 0) {
                continue;
            }
            var at = starts[idx];
            var inside = ranges.some(function (r) {
                return at >= r[0] && at < r[1];
            });
            if (inside) {
                while (mark.firstChild) {
                    mark.parentNode.insertBefore(mark.firstChild, mark);
                }
                mark.parentNode.removeChild(mark);
                changed = true;
            }
        }
        if (changed) {
            block.normalize();
        }
        return changed;
    }

    function typeset(blocks) {
        var mj = window.MathJax;
        if (!mj || blocks.length === 0) {
            return;
        }
        if (mj.Hub && mj.Hub.Queue) {
            blocks.forEach(function (b) {
                mj.Hub.Queue(["Typeset", mj.Hub, b]);
            });
        } else if (typeof mj.typesetPromise === "function") {
            mj.typesetPromise(blocks);
        }
    }

    function fixAll() {
        var seen = [];
        var marks = document.querySelectorAll("main mark, #content mark");
        for (var i = 0; i < marks.length; i++) {
            var block = marks[i].parentElement.closest(BLOCK);
            if (block && seen.indexOf(block) < 0) {
                seen.push(block);
            }
        }
        typeset(seen.filter(fixBlock));
    }

    var pending = null;
    var observer = new MutationObserver(function (records) {
        var added = records.some(function (r) {
            return Array.prototype.some.call(r.addedNodes, function (n) {
                return n.nodeName === "MARK";
            });
        });
        if (added && pending === null) {
            pending = window.setTimeout(function () {
                pending = null;
                fixAll();
            }, 0);
        }
    });

    function start() {
        var root = document.querySelector("main") || document.body;
        observer.observe(root, { childList: true, subtree: true });
        fixAll();
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", start);
    } else {
        start();
    }
})();
