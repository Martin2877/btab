<template>
  <div>
    <n-grid :x-gap="24">
      <n-grid-item span="6">
        <n-card :bordered="false" size="small" class="proCard">
          <n-thing
            class="thing-cell"
            v-for="item in typeTabList"
            :key="item.key"
            :class="{ 'thing-cell-on': type === item.key }"
            @click="switchType(item)"
          >
            <template #header>{{ item.name }}</template>
            <template #description>{{ item.desc }}</template>
          </n-thing>
        </n-card>
      </n-grid-item>
      <n-grid-item span="18">
        <n-card :bordered="false" size="small" :title="typeTitle" class="proCard">
          <BasicSetting v-if="type === 1" />
          <RevealSetting v-if="type === 2" />
          <EmailSetting v-if="type === 3" />
        </n-card>
      </n-grid-item>
    </n-grid>
  </div>
</template>
<script lang="ts">
  import { defineComponent, reactive, toRefs, computed } from 'vue';
  import { t } from '@/locales';
  import BasicSetting from './BasicSetting.vue';
  import RevealSetting from './RevealSetting.vue';
  import EmailSetting from './EmailSetting.vue';

  export default defineComponent({
    components: { BasicSetting, RevealSetting, EmailSetting },
    setup() {
      const state = reactive({
        type: 1,
      });

      const typeTabList = computed(() => [
        {
          name: t('基本设置'),
          desc: t('系统常规设置'),
          key: 1,
        },
        {
          name: t('显示设置'),
          desc: t('系统显示设置'),
          key: 2,
        },
        {
          name: t('邮件设置'),
          desc: t('系统邮件设置'),
          key: 3,
        },
      ]);

      const typeTitle = computed(
        () => typeTabList.value.find((i) => i.key === state.type)?.name
      );

      function switchType(e) {
        state.type = e.key;
      }

      return {
        ...toRefs(state),
        switchType,
        typeTabList,
        typeTitle,
      };
    },
  });
</script>
<style lang="less" scoped>
  .thing-cell {
    margin: 0 -16px 10px;
    padding: 5px 16px;

    &:hover {
      background: #f3f3f3;
      cursor: pointer;
    }
  }

  .thing-cell-on {
    background: #f0faff;
    color: #2d8cf0;

    ::v-deep(.n-thing-main .n-thing-header .n-thing-header__title) {
      color: #2d8cf0;
    }

    &:hover {
      background: #f0faff;
    }
  }
</style>
