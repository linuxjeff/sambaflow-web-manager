import {createRoot} from 'react-dom/client';
import App from './App.tsx';
import './index.css';

try {
  const savedTheme = window.localStorage.getItem('sambaguard_theme');
  document.documentElement.classList.toggle('dark', savedTheme === 'dark');
} catch {
  document.documentElement.classList.remove('dark');
}

createRoot(document.getElementById('root')!).render(<App />);
