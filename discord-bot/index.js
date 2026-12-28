import 'dotenv/config';
import {
  Client,
  GatewayIntentBits,
  REST,
  Routes,
  SlashCommandBuilder,
  EmbedBuilder,
  ActionRowBuilder,
  ButtonBuilder,
  ButtonStyle,
  AttachmentBuilder,
  ModalBuilder,
  TextInputBuilder,
  TextInputStyle,
  MessageFlags,
} from 'discord.js';
import { fileURLToPath } from 'node:url';
import { readFile } from 'node:fs/promises';

const TOKEN = process.env.DISCORD_TOKEN;
const CLIENT_ID = process.env.CLIENT_ID;
const GUILD_ID = process.env.GUILD_ID;
const KEY_URL = (process.env.KEY_URL || '').replace(/\/+$/, '');

if (!TOKEN || !CLIENT_ID || !GUILD_ID || !KEY_URL) {
  console.error('Missing env vars. Check .env');
  process.exit(1);
}

const KEY_RE = /^CKBY-[A-Z0-9]{3}-[A-Z0-9]{3}$/;
const PIKACHU_PATH = fileURLToPath(new URL('./pikachu.png', import.meta.url));
const SCRIPT_PATH = fileURLToPath(new URL('./script.txt', import.meta.url));
const MAX_CODE = 1800;

const client = new Client({ intents: [GatewayIntentBits.Guilds] });

// Slash commands. Add a new SlashCommandBuilder here, then handle it in
// interactionCreate below.
const commands = [
  new SlashCommandBuilder()
    .setName('getkey')
    .setDescription('Get your key for the script')
    .toJSON(),
];

function keyEmbed() {
  const embed = new EmbedBuilder()
    .setColor(0x2b2d31)
    .setTitle('Cokeboys Client')
    .setThumbnail('attachment://pikachu.png')
    .setDescription(
      'Get the latest Cokeboys script for your executer.\n' +
        "Copy the script from here every time. It's updated often, so an old saved copy can stop working."
    )
    .addFields({
      name: 'Keys',
      value: 'Check when your key runs out with the Check Key button.\nGet a permanent key in #🛒 | purchase.',
    })
    .setFooter({ text: 'Having issues? Open a support ticket.' });
  return embed;
}

function keyRow() {
  return new ActionRowBuilder().addComponents(
    new ButtonBuilder()
      .setLabel('🔑 Get Key')
      .setStyle(ButtonStyle.Link)
      .setURL(KEY_URL),
    new ButtonBuilder()
      .setCustomId('check_key')
      .setLabel('🔍 Check Key')
      .setStyle(ButtonStyle.Secondary),
    new ButtonBuilder()
      .setCustomId('get_script')
      .setLabel('📜 Get Script')
      .setStyle(ButtonStyle.Success)
  );
}

function keyFile() {
  return new AttachmentBuilder(PIKACHU_PATH, { name: 'pikachu.png' });
}

function keyModal() {
  const input = new TextInputBuilder()
    .setCustomId('key_input')
    .setLabel('Paste your key')
    .setPlaceholder('CKBY-XXX-XXX')
    .setStyle(TextInputStyle.Short)
    .setRequired(true);
  return new ModalBuilder()
    .setCustomId('check_key_modal')
    .setTitle('Check your key')
    .addComponents(new ActionRowBuilder().addComponents(input));
}

async function checkKey(key) {
  const res = await fetch(`${KEY_URL}/api/validate?key=${encodeURIComponent(key)}`, {
    signal: AbortSignal.timeout(8000),
  });
  if (!res.ok) throw new Error('Key server returned ' + res.status);
  const data = await res.json();
  if (!data.valid) {
    return `❌ **${key}** is expired or not valid.`;
  }
  if (data.lifetime || !data.expiresAt) {
    return `✅ **${key}** is active. It never expires.`;
  }
  const ts = Math.floor(new Date(data.expiresAt).getTime() / 1000);
  return `✅ **${key}** is active. It expires <t:${ts}:R> (<t:${ts}:f>).`;
}

client.once('clientReady', async () => {
  console.log(`Logged in as ${client.user.tag}`);
  const rest = new REST({ version: '10' }).setToken(TOKEN);
  try {
    await rest.put(Routes.applicationGuildCommands(CLIENT_ID, GUILD_ID), {
      body: commands,
    });
    console.log('Slash commands registered for guild ' + GUILD_ID);
  } catch (err) {
    console.error('Failed to register commands:', err.message);
    console.error('Invite the bot again with the "applications.commands" scope.');
  }
});

client.on('interactionCreate', async (interaction) => {
  try {
    if (interaction.isChatInputCommand()) {
      if (interaction.commandName !== 'getkey') return;
      await interaction.reply({
        embeds: [keyEmbed()],
        components: [keyRow()],
        files: [keyFile()],
      });
      return;
    }

    if (interaction.isButton() && interaction.customId === 'get_script') {
      let text = '';
      try { text = (await readFile(SCRIPT_PATH, 'utf8')).trim(); } catch {}
      if (!text) {
        await interaction.reply({ content: 'The script is not set up yet. Ask the owner to add it.', flags: MessageFlags.Ephemeral });
        return;
      }
      const safe = text.replace(/```/g, '`\u200b``');
      if (safe.length <= MAX_CODE) {
        await interaction.reply({
          content:
            'Copy the script below.\n' +
            'On PC: click Copy on the code block. On mobile: tap and hold the code block, then tap Copy.\n' +
            '```lua\n' + safe + '\n```',
          flags: MessageFlags.Ephemeral,
        });
        return;
      }
      await interaction.reply({
        content: 'The script is long, so it is in the file below. Open the file and copy all the text.',
        files: [new AttachmentBuilder(Buffer.from(text, 'utf8'), { name: 'script.lua' })],
        flags: MessageFlags.Ephemeral,
      });
      return;
    }

    if (interaction.isButton() && interaction.customId === 'check_key') {
      await interaction.showModal(keyModal());
      return;
    }

    if (interaction.isModalSubmit() && interaction.customId === 'check_key_modal') {
      const key = interaction.fields.getTextInputValue('key_input').trim().toUpperCase();
      await interaction.deferReply({ flags: MessageFlags.Ephemeral });
      if (!KEY_RE.test(key)) {
        await interaction.editReply('That is not a valid key. A key looks like CKBY-XXX-XXX.');
        return;
      }
      const msg = await checkKey(key);
      await interaction.editReply(msg);
    }
  } catch (err) {
    console.error(err);
    const flags = MessageFlags.Ephemeral;
    try {
      if (interaction.replied) {
        await interaction.followUp({ content: 'Something went wrong.', flags });
      } else if (interaction.deferred) {
        await interaction.editReply('Something went wrong.');
      } else if (interaction.isRepliable()) {
        await interaction.reply({ content: 'Something went wrong.', flags });
      }
    } catch {}
  }
});

client.on('error', (err) => {
  console.error('Client error:', err.message);
});

async function start() {
  try {
    await client.login(TOKEN);
  } catch (err) {
    console.error('Login failed:', err.message);
    console.error('Check the internet connection and DISCORD_TOKEN. Trying again in 15 seconds.');
    setTimeout(start, 15000);
  }
}
start();
