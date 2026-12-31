import { createRoot } from 'react-dom/client';
import { getTheme } from '@firm/run-ui';
import App from './App';

// Theme: the verbatim pre-paint inline script in index.html sets
// data-theme/colorScheme before first paint (rui_theme cookie >
// localStorage rui-theme > prefers-color-scheme), exactly as legacy.
// Re-assert it from @firm/run-ui getTheme() (same precedence) before render.
const theme = getTheme();
document.documentElement.setAttribute('data-theme', theme);
document.documentElement.style.colorScheme = theme;

// No StrictMode: legacy init registers window handlers/listeners once.
createRoot(document.getElementById('root')!).render(<App />);
