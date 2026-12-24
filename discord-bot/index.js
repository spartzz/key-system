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
  MessageFlags,
} from 'discord.js';
import { fileURLToPath } from 'node:url';

const TOKEN = process.env.DISCORD_TOKEN;
const CLIENT_ID = process.env.CLIENT_ID;
const GUILD_ID = process.env.GUILD_ID;
const KEY_URL = process.env.KEY_URL;

if (!TOKEN || !CLIENT_ID || !GUILD_ID || !KEY_URL) {
  console.error('Missing env vars. Check .env');
  process.exit(1);
}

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
      value: 'Check when your key runs out with `/key`.\nGet a permanent key in #🛒 | purchase.',
    })
    .setFooter({ text: 'Having issues? Open a support ticket.' });
  return embed;
}

function keyRow() {
  return new ActionRowBuilder().addComponents(
    new ButtonBuilder()
      .setLabel('🔑 Get Key')
      .setStyle(ButtonStyle.Link)
      .setURL(KEY_URL)
  );
}

const PIKACHU_PATH = fileURLToPath(new URL('./pikachu.png', import.meta.url));

function keyFile() {
  return new AttachmentBuilder(PIKACHU_PATH, { name: 'pikachu.png' });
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
  if (!interaction.isChatInputCommand()) return;
  if (interaction.commandName !== 'getkey') return;
  try {
    await interaction.reply({
      embeds: [keyEmbed()],
      components: [keyRow()],
      files: [keyFile()],
    });
  } catch (err) {
    console.error(err);
    const flags = MessageFlags.Ephemeral;
    if (interaction.replied || interaction.deferred) {
      await interaction.followUp({ content: 'Something went wrong.', flags });
    } else {
      await interaction.reply({ content: 'Something went wrong.', flags });
    }
  }
});

client.login(TOKEN);
