import { createRoot } from 'react-dom/client';
import App from './App';

// Theme: the verbatim pre-paint inline script in index.html sets
// data-theme/colorScheme before first paint (rui_theme cookie >
// localStorage rui-theme > prefers-color-scheme), exactly as legacy.
// TODO(@firm/run-ui): import { getTheme } from '@firm/run-ui' here once the
// pinned package ships its source/build: at 7e2c7bf its package.json
// "files" excludes src/ and no prepare script builds dist/, so
// node_modules/@firm/run-ui/src/index.ts does not exist after install and
// the Vite alias / tsconfig paths (kept, ready) cannot resolve. Not vendored.

// No StrictMode: legacy init registers window handlers/listeners once.
createRoot(document.getElementById('root')!).render(<App />);
