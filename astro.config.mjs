import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

export default defineConfig({
	site: 'https://pages.nist.gov',
	base: '/macos_security',
	trailingSlash: 'always',
	integrations: [
		starlight({
			title: 'mSCP',
			favicon: '/favicon.png',
			logo: {
				src: './src/assets/logo.png',
			},
			components: {
				Header: './src/components/Header.astro',
				Hero: './src/components/Hero.astro',
				PageFrame: './src/components/PageFrame.astro',
				SiteTitle: './src/components/SiteTitle.astro',
				SocialIcons: './src/components/SocialIcons.astro',
				ThemeSelect: './src/components/ThemeSelect.astro',
			},
			customCss: [
				// Path to your custom CSS file
				'./src/styles/custom.css',
				'./src/styles/home_page.css',
			],
head: [
			  // Set the saved theme and platform color before the page shows, so nothing flashes
			  {
			    tag: 'script',
			    content: `(() => {
				let platform = 'macos';
				let theme = 'auto';
				try {
					platform = localStorage.getItem('mscp-platform') || platform;
					theme = localStorage.getItem('starlight-theme') || theme;
				} catch {}
				const root = document.documentElement;
				root.dataset.platform = ['ios', 'visionos'].includes(platform) ? platform : 'macos';
				root.dataset.themeChoice = ['light', 'dark'].includes(theme) ? theme : 'auto';
			  })();`,
			  },
			  {
			    tag: 'link',
    			    attrs: {
				rel: 'stylesheet',
			        href: 'https://pages.nist.gov/nist-header-footer/css/nist-combined.css',
				},
			},
			{
                            tag: 'script',
                            attrs: {
                                src: 'https://pages.nist.gov/nist-header-footer/js/nist-header-footer-v-2.0.js',
                                type: 'text/javascript',
                                defer: 'defer',
				 },
                        },
			{
		tag: 'script',
		attrs: {
			src: 'https://www.googletagmanager.com/gtag/js?id=G-QBDGYZRSGT',
			async: true,
		},
	},
	{
		tag: 'script',
		children: `
			window.dataLayer = window.dataLayer || [];
			function gtag(){dataLayer.push(arguments);}
			gtag('js', new Date());
			gtag('config', 'G-QBDGYZRSGT');
		`,
	},
			],
			social: [
	{ icon: 'github', label: 'GitHub', href: 'https://github.com/usnistgov/macos_security' },
	{ icon: 'slack', label: 'Slack', href: 'https://macadmins.slack.com/archives/C0158JKQTC5' },
],
			sidebar: [
				{
					label: 'Welcome',
					collapsed: false,
					items: [
						{ label: 'Introduction', link: '/welcome/introduction/' },
						{ label: 'Getting Started', link: '/welcome/getting-started/' },
						{ label: 'Quick Guide', link: '/welcome/quick-guide/' },
					],
				},
				{
					label: 'mSCP 2.0',
					collapsed: false,
					badge: { text: 'New', variant: 'success' },
					items: [
						{ label: 'Overview', link: '/mscp-2/overview/' },
					],
				},
				{
					label: 'Baselines',
					collapsed: true,
					items: [
						{ label: 'What Are Baselines?', link: '/baselines/what-are-baselines/' },
						{ label: 'How to Generate Baselines', link: '/baselines/how-to-generate-baselines/' },
						{ label: 'Baseline File Layout', link: '/baselines/baseline-file-layout/' },
						{ label: 'Tailoring a Baseline', link: '/baselines/tailoring-a-baseline/' },
					],
				},
				{
					label: 'Guidance',
					collapsed: true,
					items: [
						{ label: 'What Is Guidance?', link: '/guidance/what-is-guidance/' },
						{ label: 'How to Generate Guidance', link: '/guidance/how-to-generate-guidance/' },
						{ label: 'Guidance File Example', link: '/guidance/guidance-file-example/' },
					],
				},
				{
					label: 'Configuration Profiles',
					collapsed: true,
					items: [
						{ label: 'What Are Configuration Profiles?', link: '/configuration-profiles/what-are-configuration-profiles/' },
						{ label: 'How to Generate Configuration Profiles', link: '/configuration-profiles/how-to-generate-configuration-profiles/' },
						{ label: 'Configuration Profile Layout', link: '/configuration-profiles/configuration-profile-layout/' },
					],
				},
				{
					label: 'DDM Components',
					collapsed: true,
					items: [
						{ label: 'What Is DDM?', link: '/ddm-components/what-is-ddm/' },
						{ label: 'How to Generate DDM Components', link: '/ddm-components/how-to-generate-ddm-components/' },
						{ label: 'DDM Component Layout', link: '/ddm-components/ddm-component-layout/' },
					],
				},
				{
					label: 'Compliance Scripts',
					collapsed: true,
					items: [
						{ label: 'What Are Compliance Scripts?', link: '/compliance-scripts/what-are-compliance-scripts/' },
						{ label: 'How to Generate Compliance Scripts', link: '/compliance-scripts/how-to-generate-compliance-scripts/' },
						{ label: 'Compliance Script Layout', link: '/compliance-scripts/compliance-script-layout/' },
						{ label: 'Exempting Rules', link: '/compliance-scripts/exempting-rules/' },
					],
				},
				{
					label: 'Other Generated Content',
					collapsed: true,
					items: [
						{ label: 'Generate Mapping', link: '/other/generate-mapping/' },
						{ label: 'Generate SCAP', link: '/other/generate-scap/' },
						{ label: 'Generate Localization', link: '/other/generate-localization/' },
					],
				},
				{
					label: 'Personalization',
					collapsed: true,
					items: [
						{ label: 'Tailoring Rules', link: '/personalization/tailoring-rules/' },
						{ label: 'Customizing Rules', link: '/personalization/customize-rules/' },
					],
				},
				{
					label: 'Repository',
					collapsed: true,
					items: [
						{ label: 'Directory Layout', link: '/repository/directory-layout/' },
						{ label: 'Includes Directory', link: '/repository/includes-directory/' },
						{ label: 'Rule File Layout', link: '/repository/rule-file-layout/' },
						{ label: 'Sections File Layout', link: '/repository/sections-file-layout/' },
						{ label: 'Script Arguments', link: '/repository/script-arguments-list/' },
					],
				},
				{
					label: 'mSCP 2.0 API',
					collapsed: true,
					badge: { text: 'New', variant: 'success' },
					items: [{ autogenerate: { directory: 'api' } }],
				},
				{
					label: 'More Information',
					collapsed: true,
					items: [
						{ label: 'Training & Resources', link: '/more-information/resources/' },
						{ label: 'Additional Documents', link: '/more-information/additional-documents/' },
						{ label: 'How to Contribute', link: '/more-information/contributing/' },
						{ label: 'Vendor Attribution', link: '/more-information/vendor-attribution/' },
						{ label: 'FAQ', link: '/more-information/faq/' },
					],
				},
			],
			editLink: {
				baseUrl: 'https://github.com/usnistgov/macos_security/edit/nist-pages-docs/',
			},
			lastUpdated: true,
		}),
	],
});