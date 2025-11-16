export const metadata = {
    title: 'Guarded RAG',
    description: 'RAG pipeline with layered prompt-injection defenses',
}

export default function RootLayout({ children }: { children: React.ReactNode }) {
    return (
        <html lang="en">
            <body>{children}</body>
        </html>
    )
}
