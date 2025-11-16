export default function Home() {
    return (
        <main style={{ fontFamily: 'system-ui, sans-serif', padding: 32, maxWidth: 720 }}>
            <h1>Guarded RAG API</h1>
            <p>This app exposes two API routes:</p>
            <ul>
                <li>
                    <code>POST /api/ingest</code> - ingest a document into Pinecone (MalPID-filtered)
                </li>
                <li>
                    <code>POST /api/chat</code> - ask a question; set <code>guarded: true</code> to enable
                    the annotation + nonce-wrapped context defense
                </li>
            </ul>
            <p>See the repository README for request formats.</p>
        </main>
    )
}
