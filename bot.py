import os
import discord
from discord.ext import commands
from flask import Flask
import threading
from scanner import WebScanner

# --- FLASK AYARLARI (Sadece 'Bot Aktif' Yazısı) ---
app = Flask(__name__)

@app.route('/')
def index():
    return "Bot Aktif"

@app.route('/ping')
def ping():
    return "pong", 200

def run_flask():
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port)

# --- DISCORD AYARLARI ---
intents = discord.Intents.default()
intents.message_content = True
bot = commands.Bot(command_prefix='!', intents=intents)

@bot.event
async def on_ready():
    print(f'Discord Botu Aktif: {bot.user.name}')

@bot.command(name='url')
async def scan_url(ctx, url: str):
    await ctx.send(f"🔍 **{url}** taranıyor... Raporu DM olarak göndereceğim.")
    
    try:
        scanner = WebScanner(url)
        results = scanner.run_all()
        
        report = f"🛡️ **GÜVENLİK TARAMA RAPORU: {results['target']}**\n"
        report += f"📅 **Tarih:** {results['scan_time']}\n"
        report += f"🔌 **Açık Portlar:** {', '.join(map(str, results['open_ports'])) if results['open_ports'] else 'Kapalı'}\n"
        report += f"🔒 **SSL:** {results['ssl_info'].get('version', 'Bilinmiyor')}\n"
        report += f"⚠️ **Tespit Edilen Olası Açıklar:**\n"
        
        if results['vulnerabilities']:
            for v in results['vulnerabilities']:
                report += f"- {v}\n"
        else:
            report += "- Belirgin bir açık bulunamadı.\n"
            
        try:
            await ctx.author.send(report)
            await ctx.send(f"✅ {ctx.author.mention}, rapor DM kutuna gönderildi!")
        except discord.Forbidden:
            await ctx.send(f"❌ {ctx.author.mention}, DM kutun kapalı! Lütfen DM'lerini aç ve tekrar dene.")
            
    except Exception as e:
        await ctx.send(f"❌ Tarama hatası: {str(e)}")

# --- ANA ÇALIŞTIRMA ---
if __name__ == '__main__':
    threading.Thread(target=run_flask).start()
    
    token = os.environ.get('DISCORD_TOKEN')
    if token:
        bot.run(token)
    else:
        print("HATA: DISCORD_TOKEN bulunamadı!")
