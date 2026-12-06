import { isPreview, client } from './chain';
import { config } from './chain/config';
import { IdentityProvider } from './state/identity';
import { Hero } from './sections/Hero';
import { HowItWorks } from './sections/HowItWorks';
import { Board } from './sections/Board';
import { Admin, Council, Notary, Vault } from './sections/Realms';
import { Verify } from './sections/Verify';
import { Limits, UseIt } from './sections/Closing';

const nav: [string, string, string][] = [
  ['I', 'top', 'Section'],
  ['II', 'how', 'Method'],
  ['III', 'board', 'Board'],
  ['IV', 'vault', 'Vault'],
  ['V', 'notary', 'Notary'],
  ['VI', 'council', 'Council'],
  ['VII', 'admin', 'Admin'],
  ['VIII', 'verify', 'Verify'],
  ['IX', 'use', 'Use'],
  ['X', 'limits', 'Limits'],
];

export function App() {
  return (
    <IdentityProvider>
      <a className="skip" href="#main">
        Skip to content
      </a>
      <header className="masthead">
        <a className="wordmark" href="#top">
          Sequoia
        </a>
        <p className="masthead-sub">post-quantum authorisation for Gno.land realms</p>
        <p className={`netstate ${isPreview ? 'netstate-preview' : ''}`} role="status">
          {isPreview ? (
            <>
              <strong>Offline preview.</strong> No chain is configured: signing and verification are real, the
              realms are simulated in this page.
            </>
          ) : (
            <>
              Chain <span className="mono">{client.chainId}</span> at{' '}
              <span className="mono">{config.rpcUrl}</span>
            </>
          )}
        </p>
        <nav aria-label="Plates">
          <ol>
            {nav.map(([n, id, name]) => (
              <li key={id}>
                <a href={`#${id}`}>
                  <span className="mono">{n}</span> {name}
                </a>
              </li>
            ))}
          </ol>
        </nav>
      </header>
      <main id="main">
        <Hero />
        <HowItWorks />
        <Board />
        <Vault />
        <Notary />
        <Council />
        <Admin />
        <Verify />
        <UseIt />
        <Limits />
      </main>
      <footer className="colophon">
        <p>
          Sequoia · a Gno.land hackathon entry · not audited · not deployed to a public network. Set in
          Gloock, Schibsted Grotesk and Martian Mono, served from this site.
        </p>
      </footer>
    </IdentityProvider>
  );
}
