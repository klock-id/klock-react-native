import { defineConfig } from 'tsup';

export default defineConfig({
  entry: ['src/index.tsx'],
  format: ['esm', 'cjs'],
  dts: true,
  clean: true,
  splitting: false,
  target: 'es2022',
  external: ['react', 'react-native', '@klock-id/js', 'expo-secure-store', 'expo-web-browser', 'expo-auth-session', 'expo-crypto', 'react-native-passkey'],
});
